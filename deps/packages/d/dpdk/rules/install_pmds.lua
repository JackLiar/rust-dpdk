-- Install DPDK PMD drivers when a target is installed.
--
-- DPDK registers PMDs by dlopen()ing the driver shared libraries at runtime,
-- so `xmake install` cannot discover them by following the target's shared
-- library dependencies. Apply this rule to copy the PMDs as well:
--
--   add_requires("dpdk", {system = false, configs = {
--       pmd_path = "<prefix>/lib/dpdk/pmds",
--   }})
--
--   target("app")
--       add_packages("dpdk")
--       add_rules("@dpdk/install_pmds")
--
-- The drivers are installed to <target-libdir>/dpdk/pmds. Note that
-- RTE_EAL_PMD_PATH must point to the same directory, otherwise EAL will keep
-- loading the PMDs from the dpdk package cache.
--
-- For xpack packages (deb/targz/...), apply @dpdk/xpack_pmds to the target
-- instead; that rule stages the same files into the xpack package.

rule("install_pmds")
    after_install(function (target)
        if not target:is_plat("linux") then
            return
        end

        -- Parse the rte_* library names from a pkg-config link flag field.
        local function parse_pc_libraries(pcfile, field)
            local names = {}
            local content = io.readfile(pcfile)
            if content then
                -- join continued lines
                content = content:gsub("\\\r?\n", " ")
                for line in content:gmatch("[^\r\n]+") do
                    if line:find(field .. ":", 1, true) == 1 then
                        -- e.g. -l:librte_net_ixgbe.a
                        for name in line:gmatch("%-l:librte_([%w_]+)%.a") do
                            names[name] = true
                        end
                        -- e.g. -lrte_eal
                        for name in line:gmatch("%-lrte_([%w_]+)") do
                            names[name] = true
                        end
                    end
                end
            end
            return names
        end

        -- Get the PMD driver names built by the dpdk package.
        --
        -- libdpdk.pc lists both drivers and regular libraries in Libs.private,
        -- while libdpdk-libs.pc lists only the regular libraries in Libs. The
        -- difference is the set of PMD drivers.
        --
        -- This is only used as a fallback for DPDK packages installed with a
        -- flat lib directory (no lib/dpdk/pmds-* subdirectory).
        local function get_pmd_names(libdir)
            local pkgconfigdir = path.join(libdir, "pkgconfig")
            local libdpdk_pc = path.join(pkgconfigdir, "libdpdk.pc")
            local libdpdk_libs_pc = path.join(pkgconfigdir, "libdpdk-libs.pc")
            if not (os.isfile(libdpdk_pc) and os.isfile(libdpdk_libs_pc)) then
                os.raise("@dpdk/install_pmds: cannot find DPDK pkg-config files under %s", pkgconfigdir)
            end

            local corelibs = parse_pc_libraries(libdpdk_libs_pc, "Libs")
            local alllibs = parse_pc_libraries(libdpdk_pc, "Libs.private")
            local names = {}
            for name in pairs(alllibs) do
                if not corelibs[name] then
                    table.insert(names, name)
                end
            end
            table.sort(names)
            return names
        end

        -- Locate the dedicated PMD directory installed by the dpdk package,
        -- e.g. <libdir>/dpdk/pmds-21.0.
        local function get_pmd_dir(libdir)
            local pmddirs = os.dirs(path.join(libdir, "dpdk", "pmds-*"))
            if pmddirs and #pmddirs > 0 then
                table.sort(pmddirs)
                return pmddirs[#pmddirs]
            end
        end

        local pkg = target:pkg("dpdk")
        if not pkg then
            os.raise("@dpdk/install_pmds: target(%s) must add_packages(\"dpdk\")", target:name())
        end

        local libdir
        for _, dir in ipairs(table.wrap(pkg:get("linkdirs"))) do
            if os.isdir(dir) then
                libdir = dir
                break
            end
        end
        if not libdir then
            os.raise("@dpdk/install_pmds: cannot find the dpdk library directory")
        end

        local pmddir = get_pmd_dir(libdir)
        local srcfiles
        if pmddir then
            srcfiles = os.files(path.join(pmddir, "*.so*"))
        else
            -- Fallback for a flat install layout.
            local pmdnames = get_pmd_names(libdir)
            srcfiles = {}
            for _, name in ipairs(pmdnames) do
                table.join2(srcfiles, os.files(path.join(libdir, "librte_" .. name .. ".so*")))
            end
        end

        if #srcfiles == 0 then
            os.raise("@dpdk/install_pmds: no DPDK PMD drivers found in %s", pmddir or libdir)
        end

        local libinstalldir = target:libdir()
        if not libinstalldir then
            os.raise("@dpdk/install_pmds: please set the install directory")
        end
        local destdir = path.absolute(path.join(libinstalldir, "dpdk", "pmds"))
        os.mkdir(destdir)

        for _, srcfile in ipairs(srcfiles) do
            os.vcp(srcfile, destdir, {
                symlink = true,
                force = true,
            })
        end

        print("installing %d dpdk pmd files to %s", #srcfiles, destdir)

        -- EAL loads PMDs from RTE_EAL_PMD_PATH; make sure the user knows when
        -- the configured path does not match where the drivers were installed.
        local pmd_path = pkg:requireconf("configs", "pmd_path")
        if not pmd_path or pmd_path == "" then
            wprint("@dpdk/install_pmds: RTE_EAL_PMD_PATH is not overridden, "
                .. "EAL will not load the PMDs installed in %s; rebuild dpdk with "
                .. "--dpdk_pmd_path=%s", destdir, destdir)
        elseif path.absolute(pmd_path) ~= destdir then
            wprint("@dpdk/install_pmds: RTE_EAL_PMD_PATH is %s, but the PMDs were "
                .. "installed to %s", pmd_path, destdir)
        end
    end)
