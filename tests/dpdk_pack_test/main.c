#include <rte_eal.h>

int main(int argc, char **argv) {
    int ret = rte_eal_init(argc, argv);
    return ret < 0 ? 1 : 0;
}
