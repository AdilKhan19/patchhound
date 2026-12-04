#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// Unchanged helper function 1
int calculate_checksum(const char *data, size_t len) {
    int sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum = (sum + (unsigned char)data[i]) % 256;
    }
    return sum;
}

// Unchanged helper function 2
void log_event(const char *event_type, int code) {
    printf("[AUDIT] Event=%s | Status=%d\n", event_type, code);
}

// PATCHED FUNCTION: Bounds check added & backdoor removed
int process_packet(const char *user_input) {
    char buffer[32];

    // Fix 1: Reject oversized inputs before copying
    if (user_input == NULL || strlen(user_input) >= sizeof(buffer)) {
        return 0;
    }

    // Fix 2: Safe bounded copy instead of strcpy
    strncpy(buffer, user_input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0';

    if (strncmp(buffer, "AUTH:", 5) == 0) {
        return 1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <packet_data>\n", argv[0]);
        return 1;
    }

    int cs = calculate_checksum(argv[1], strlen(argv[1]));
    log_event("PACKET_RECEIVED", cs);

    if (process_packet(argv[1])) {
        printf("Access Granted.\n");
    } else {
        printf("Access Denied.\n");
    }
    return 0;
}