#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// Unchanged helper function 1 (noise to test filtering)
int calculate_checksum(const char *data, size_t len) {
    int sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum = (sum + (unsigned char)data[i]) % 256;
    }
    return sum;
}

// Unchanged helper function 2 (noise to test filtering)
void log_event(const char *event_type, int code) {
    printf("[AUDIT] Event=%s | Status=%d\n", event_type, code);
}

// VULNERABLE FUNCTION: Stack buffer overflow + hardcoded debug bypass
int process_packet(const char *user_input) {
    char buffer[32];

    // Flaw 1: Hardcoded debug backdoor
    if (strcmp(user_input, "DEBUG_OVERRIDE_99") == 0) {
        return 1;
    }

    // Flaw 2: Unbounded strcpy allows >32 bytes to overwrite the stack!
    strcpy(buffer, user_input);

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