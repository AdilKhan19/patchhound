#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

// Patched: checks for integer overflow before malloc()
char *allocate_packet_buffer(uint32_t count, uint32_t item_size, const char *payload) {
    if (item_size != 0 && count > UINT32_MAX / item_size) {
        return NULL;
    }
    uint32_t total_bytes = count * item_size;
    char *buf = (char *)malloc(total_bytes);
    if (!buf) return NULL;
    memcpy(buf, payload, total_bytes);
    return buf;
}

int main(int argc, char *argv[]) {
    if (argc < 2) return 1;
    char *res = allocate_packet_buffer(1024, 64, argv[1]);
    if (res) {
        printf("Allocated buffer at %p\n", (void *)res);
        free(res);
    }
    return 0;
}
