-- Package DPDK PMD drivers into xpack output (deb, targz, zip, ...).
--
-- DPDK registers PMDs by dlopen()ing the driver shared libraries at runtime,
-- so xpack cannot discover them from the target's shared library dependencies.
-- Apply this rule to the target that is being packaged:
--
--   target("app")
--       add_packages("dpdk")
--       add_rules("@dpdk/xpack_pmds")
--
-- The drivers are staged into <package-libdir>/dpdk/pmds. For a deb package
-- this becomes /usr/lib/dpdk/pmds by default, so build DPDK with
-- --dpdk_pmd_path=/usr/lib/dpdk/pmds if EAL should load them from there.
--
-- Use @dpdk/install_pmds for plain `xmake install`; the two rules are kept
-- separate so installing and packaging do not depend on each other.

rule("xpack_pmds")
    after_installcmd(function (target, batchcmds, opt)
        if not target:is_plat("linux") then
            return
        end

        local pkg = target:pkg("dpdk")
        if not pkg then
            os.raise("@dpdk/xpack_pmds: target(%s) must add_packages(\"dpdk\")", target:name())
        end

        local libdir
        for _, dir in ipairs(table.wrap(pkg:get("linkdirs"))) do
            if os.isdir(dir) then
                libdir = dir
                break
            end
        end
        if not libdir then
            os.raise("@dpdk/xpack_pmds: cannot find the dpdk library directory")
        end

        -- The dpdk package keeps PMDs in a dedicated directory, e.g.
        -- <libdir>/dpdk/pmds-21.0.
        local pmddirs = os.dirs(path.join(libdir, "dpdk", "pmds-*"))
        if not pmddirs or #pmddirs == 0 then
            os.raise("@dpdk/xpack_pmds: no DPDK PMD directory under %s", libdir)
        end
        table.sort(pmddirs)
        local pmddir = pmddirs[#pmddirs]

        local destdir = path.join(opt.package:libdir(), "dpdk", "pmds")
        batchcmds:mkdir(destdir)

        -- -a keeps the .so -> .so.21 -> .so.21.0 symlink chain. This matters:
        -- deb's per-file `install -Dpm0644` would materialize the symlinks and
        -- EAL could then dlopen the same driver twice from different inodes.
        --
        -- Pass a path object so the deb backend rewrites the staging path to
        -- $(PREFIX)/... (it only translates absolute paths for cmd.program).
        batchcmds:execv("cp", {"-a", pmddir .. "/.", path(destdir)})

        print("packing dpdk pmd files from %s to %s", pmddir, destdir)
    end)

    after_uninstallcmd(function (target, batchcmds, opt)
        if not target:is_plat("linux") then
            return
        end
        batchcmds:rmdir(path.join(opt.package:libdir(), "dpdk", "pmds"), {emptydirs = true})
    end)
