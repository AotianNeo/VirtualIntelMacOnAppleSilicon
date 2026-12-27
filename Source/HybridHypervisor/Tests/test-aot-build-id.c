// Prints the AOT cache's ABI hash. run-all.sh builds this twice, with a
// different BUILD, as if the translator had changed: the hashes must differ.
// A second run of the same build has to print the same one.
#include "../Sources/CEngine/aot_cache.c"

volatile int build = BUILD;

int main(void) {
    printf("%016llx\n", (unsigned long long)aot_compute_abi_hash(0, 0));
}
