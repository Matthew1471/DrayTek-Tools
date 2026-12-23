/*
 * This file is part of DrayTek-Tools <https://github.com/Matthew1471/DrayTek-Tools>
 * Copyright (c) 2024 Matthew1471!
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

// Adapted from https://gist.github.com/sgarwood/c60883ad2921893d1e9def4bd22b0728

#define _DEFAULT_SOURCE    // Enable POSIX and BSD APIs (sigaction, ether_aton_r) in strict ISO C mode.

#include <arpa/inet.h>     // inet_* functions (includes netinet/in.h).
#include <assert.h>        // assert() function.
#include <errno.h>         // Standard error number types.
#include <net/ethernet.h>  // Ethernet definitions and structures.
#include <netinet/ether.h> // ether_* functions (includes net/ethernet.h).
#include <netinet/in.h>    // sockaddr_in type (includes sys/socket.h).
#include <openssl/evp.h>   // EVP_Digest() and AES-128-CBC functions ("apt-get install libssl-dev" if missing).
#include <signal.h>        // sigaction() and sigemptyset() functions, sig_atomic_t type and SIGINT and SIGTERM macros.
#include <stdbool.h>       // bool, true, and false.
#include <stdint.h>        // uint8_t, uint32_t, and int32_t.
#include <stdio.h>         // fprintf(), snprintf(), perror() and printf() functions.
#include <stdlib.h>        // EXIT_SUCCESS and EXIT_FAILURE macros.
#include <string.h>        // memcmp() and memcpy() functions.
#include <sys/socket.h>    // bind(), recvfrom(), setsockopt() and socket() functions.
#include <sys/types.h>     // System call data types.
#include <unistd.h>        // close() function.

#ifndef DEBUG
#define DEBUG 0            // Whether to print debugging information.
#endif

#define BPS_PER_MBPS 1000000  // Number of bits per second in a megabit per second.
#define DSL_STATUS_LENGTH 116 // The length of a DSL Status message in bytes.

// Used to signal when the program should exit.
static volatile sig_atomic_t should_stop = 0;

// Define the WanType enumeration.
enum WanType {
    ETHERNET = 0,
    ADSL = 1,
    FIBER = 2,
    USB = 3,
    VIRTUAL_ETHERNET = 4,
    VIRTUAL_ADSL = 5,
    VDSL = 6,
    WIRELESS = 7,
    WIRELESS_5G = 8,
    GFAST = 9
};

// Define the DslStatus structure.
struct DslStatus {
    uint8_t protocol_signature[4];           // 0
    uint32_t dsl_upload_speed;               // 4
    uint32_t dsl_download_speed;             // 8
    uint32_t adsl_tx_cells;                  // 12
    uint32_t adsl_rx_cells;                  // 16
    uint32_t adsl_tx_crc_errors;             // 20
    uint32_t adsl_rx_crc_errors;             // 24
    uint32_t wan_type;                       // 28
    uint32_t timestamp;                      // 32
    uint32_t vdsl_snr_upload;                // 36
    uint32_t vdsl_snr_download;              // 40
    uint32_t adsl_loop_att;                  // 44
    uint32_t adsl_snr_margin;                // 48
    char modem_running_firmware_version[20]; // 52
    char modem_running_mode[18];             // 72 VDSL Profile or ADSL mode
    char modem_running_state[16];            // 90
    uint8_t padding[10];                     // 106
    // 116 Total Bytes
};

// Compile time check that DslStatus struct is DSL_STATUS_LENGTH.
#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(struct DslStatus) == DSL_STATUS_LENGTH, "DslStatus struct size mismatch.");
#endif

// Function to optionally output the MAC address and decryption key.
static void print_debug_info(const struct ether_addr *mac_address, const uint8_t *key, size_t key_length) {
    printf("\nMAC Address: %02X%02X%02X%02X%02X%02X\n",
        mac_address->ether_addr_octet[0],
        mac_address->ether_addr_octet[1],
        mac_address->ether_addr_octet[2],
        mac_address->ether_addr_octet[3],
        mac_address->ether_addr_octet[4],
        mac_address->ether_addr_octet[5]);

    printf("Key/IV: %s\n", (const char *)key);
    for (size_t byte_index = 0; byte_index < key_length; byte_index++) {
        printf(" Key #%zu = %c = 0x%02X\n", byte_index, key[byte_index] ? key[byte_index] : '.', key[byte_index]);
    }
}

// Converts a WanType enum value into a human-readable string.
static const char *wan_type_to_string(enum WanType wan_type) {
    static const char *const names[] = {
        [ETHERNET]         = "Ethernet",
        [ADSL]             = "ADSL",
        [FIBER]            = "Fiber",
        [USB]              = "USB",
        [VIRTUAL_ETHERNET] = "Virtual Ethernet",
        [VIRTUAL_ADSL]     = "Virtual ADSL",
        [VDSL]             = "VDSL",
        [WIRELESS]         = "Wireless",
        [WIRELESS_5G]      = "Wireless 5G",
        [GFAST]            = "G.fast"
    };

    if ((size_t)wan_type < (sizeof(names) / sizeof(names[0])) && names[wan_type] != NULL) {
        return names[wan_type];
    }

    return "Unknown";
}

// Outputs the parsed DSL Status fields to stdout.
static void print_dsl_status(enum WanType wan_type, const struct DslStatus *dsl_status) {
    printf("\n");
    if (DEBUG) {
        printf(" DSL Status Protocol Signature: 0x%02X, 0x%02X, 0x%02X, 0x%02X\n",
            dsl_status->protocol_signature[0],
            dsl_status->protocol_signature[1],
            dsl_status->protocol_signature[2],
            dsl_status->protocol_signature[3]
        );
    }

    int32_t dsl_upload_speed = (int32_t)ntohl(dsl_status->dsl_upload_speed);
    printf(" DSL Upload Speed: %d bps (%d Mbps)\n", dsl_upload_speed, dsl_upload_speed / BPS_PER_MBPS);

    int32_t dsl_download_speed = (int32_t)ntohl(dsl_status->dsl_download_speed);
    printf(" DSL Download Speed: %d bps (%d Mbps)\n", dsl_download_speed, dsl_download_speed / BPS_PER_MBPS);

    if (DEBUG || wan_type == ADSL) {
        printf(" ADSL TX Cells: %d\n", (int32_t)ntohl(dsl_status->adsl_tx_cells));
        printf(" ADSL RX Cells: %d\n", (int32_t)ntohl(dsl_status->adsl_rx_cells));
        printf(" ADSL TX CRC Errors: %d\n", (int32_t)ntohl(dsl_status->adsl_tx_crc_errors));
        printf(" ADSL RX CRC Errors: %d\n", (int32_t)ntohl(dsl_status->adsl_rx_crc_errors));
    }

    printf(" WAN Type: %s\n", wan_type_to_string(wan_type));

    if (DEBUG) {
        printf(" Timestamp: %d\n", (int32_t)ntohl(dsl_status->timestamp));
    }

    if (DEBUG || wan_type == VDSL) {
        printf(" VDSL SNR Upload: %d\n", (int32_t)ntohl(dsl_status->vdsl_snr_upload));
        printf(" VDSL SNR Download: %d\n", (int32_t)ntohl(dsl_status->vdsl_snr_download));
    }

    if (DEBUG || wan_type == ADSL) {
        printf(" ADSL Loop Attenuation: %d\n", (int32_t)ntohl(dsl_status->adsl_loop_att));
        printf(" ADSL SNR Margin: %d\n", (int32_t)ntohl(dsl_status->adsl_snr_margin));
    }

    printf(" Modem Running Firmware Version: %.*s\n", (int)sizeof(dsl_status->modem_running_firmware_version), dsl_status->modem_running_firmware_version);
    printf(" Modem Running Mode: %.*s\n", (int)sizeof(dsl_status->modem_running_mode), dsl_status->modem_running_mode);
    printf(" Modem Running State: %.*s\n", (int)sizeof(dsl_status->modem_running_state), dsl_status->modem_running_state);

    if (DEBUG) {
        printf(" Padding: ");
        for (size_t byte_index = 0; byte_index < sizeof(dsl_status->padding); byte_index++) {
            printf("%s0x%02X", byte_index > 0 ? ", " : "", dsl_status->padding[byte_index]);
        }
        printf("\n");
    }

    printf("\n");

    // Flush buffers.
    fflush(stdout);
}

// Decrypts DSL Status broadcast bytes into the DslStatus structure.
static int decrypt_dsl_status(const struct ether_addr *mac_address, const uint8_t *payload, struct DslStatus *dsl_status) {
    // The protocol identifies itself with these bytes.
    const uint8_t protocol_signature[4] = {0x20, 0x52, 0x05, 0x20};

    // Check the payload is a DSL Status message.
    if (memcmp(payload, protocol_signature, sizeof(protocol_signature)) != 0) {
        fprintf(stderr, "Error: Incorrect protocol signature bytes.\n");
        return -EPROTO;
    }

    // The encryption key is the first 5 bytes from the SHA-1 digest.
    uint8_t message_digest[EVP_MAX_MD_SIZE];
    if (EVP_Digest(mac_address, ETH_ALEN, message_digest, NULL, EVP_sha1(), NULL) != 1) {
        fprintf(stderr, "Error: Failed to compute SHA-1 digest.\n");
        return -EIO;
    }

    // Create a 17 byte array (including null terminator) and set all positions to null (we will populate only 10 bytes).
    uint8_t key[16 + 1] = {0};

    // Get the first 10 uppercase hexadecimal characters of the digest.
    snprintf((char *)key, sizeof(key), "%02X%02X%02X%02X%02X",
        message_digest[0],
        message_digest[1],
        message_digest[2],
        message_digest[3],
        message_digest[4]);

    // Debugging.
    if (DEBUG) {
        print_debug_info(mac_address, key, sizeof(key) - 1);
    }

    // Copy the protocol_signature to the dsl_status prior to decryption.
    memcpy(dsl_status, payload, sizeof(protocol_signature));

    // Allocate an OpenSSL cipher context for AES-128-CBC decryption.
    EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
    if (!cipher) {
        fprintf(stderr, "Error: Cipher allocation failed.\n");
        return -ENOMEM;
    }

// Compile time check that DSL_STATUS_LENGTH without the protocol_signature is a multiple of 16-bytes for AES block size.
#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert((DSL_STATUS_LENGTH - sizeof(protocol_signature)) % 16 == 0, "Encrypted payload must be a multiple of the 16-byte AES block size");
#endif

    // Track bytes written during decryption and point past the 4-byte unencrypted protocol signature.
    int decrypted_length = 0, final_length = 0;
    const uint8_t *encrypted_body = payload + sizeof(protocol_signature);
    uint8_t *decrypted_body = (uint8_t *)dsl_status + sizeof(protocol_signature);
    int encrypted_body_length = DSL_STATUS_LENGTH - (int)sizeof(protocol_signature);

    // Initialise the AES decrypter (the iv/key has to be 16 bytes for AES128).
#if defined(OPENSSL_VERSION_PREREQ) && OPENSSL_VERSION_PREREQ(3, 0)
    bool init_success = (EVP_DecryptInit_ex2(cipher, EVP_aes_128_cbc(), key, key, NULL) == 1);
#else
    bool init_success = (EVP_DecryptInit_ex(cipher, EVP_aes_128_cbc(), NULL, key, key) == 1);
#endif

    bool decrypt_success =
             // Check OpenSSL initialisation.
             init_success &&

             // Disable PKCS#7 padding.
             (EVP_CIPHER_CTX_set_padding(cipher, 0) == 1) &&

             // Decrypt the payload (skipping the first 4 signature bytes).
             (EVP_DecryptUpdate(cipher, decrypted_body, &decrypted_length, encrypted_body, encrypted_body_length) == 1) &&

             // Finalise decryption and verify block alignment.
             (EVP_DecryptFinal_ex(cipher, decrypted_body + decrypted_length, &final_length) == 1);

    // Free the OpenSSL cipher context before checking the decryption result.
    EVP_CIPHER_CTX_free(cipher);

    // Check whether any stage of the AES-128-CBC decryption failed.
    if (!decrypt_success) {
        fprintf(stderr, "Error: AES-128-CBC decryption failed.\n");
        return -EIO;
    }

    // Return success.
    return 0;
}

// Signal handler that flags the receive loop to terminate cleanly.
static void handle_signal(int sig) {
    // This line does nothing but prevents the unused parameter warning.
    (void)sig;

    // Set the flag to stop the loop.
    should_stop = 1;
}

// Listens for UDP DSL Status broadcasts, decrypts them, and prints the results.
static int receive_data(const char *mac_address_string) {
    // Get the MAC address string in bytes.
    struct ether_addr mac_address;
    if (ether_aton_r(mac_address_string, &mac_address) == NULL) {
        fprintf(stderr, "Error: Invalid MAC address format.\n");
        return EXIT_FAILURE;
    }

    // Create an IPv4 datagram socket using UDP.
    int socket_fd;
    if ((socket_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
        perror("socket() failed");
        return EXIT_FAILURE;
    }

    // Permit multiple receiver threads listening.
    int reuse_addr = 1;
    if (setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR, &reuse_addr, sizeof(reuse_addr)) < 0) {
        perror("setsockopt() failed");
        close(socket_fd);
        return EXIT_FAILURE;
    }

    // Construct bind structure.
    struct sockaddr_in broadcast_address = {0};
    broadcast_address.sin_family = AF_INET;                   // Internet address family.
    broadcast_address.sin_addr.s_addr = htonl(INADDR_ANY);    // Any incoming interface.
    broadcast_address.sin_port = htons(4944);                 // Broadcast port.

    // Bind to the broadcast port.
    if (bind(socket_fd, (struct sockaddr *)&broadcast_address, sizeof(broadcast_address)) < 0) {
        perror("bind() failed");
        close(socket_fd);
        return EXIT_FAILURE;
    }

    // Register the signal handler without SA_RESTART so recvfrom() exits immediately on Ctrl+C / SIGTERM.
    struct sigaction signal_action = {0};
    signal_action.sa_handler = handle_signal;
    sigemptyset(&signal_action.sa_mask);
    signal_action.sa_flags = 0;

    if (sigaction(SIGINT, &signal_action, NULL) < 0 || sigaction(SIGTERM, &signal_action, NULL) < 0) {
        perror("sigaction() failed");
        close(socket_fd);
        return EXIT_FAILURE;
    }

    // Now listening for messages until the program is exited.
    while (!should_stop) {
        // Buffer for received UDP payload.
        uint8_t received_payload[DSL_STATUS_LENGTH + 1];

        // The sender address.
        struct sockaddr_in sender_address;
        socklen_t address_length = sizeof(sender_address);

        // Attempt to receive a broadcast packet. Blocks until a UDP packet arrives or a signal (SIGINT/SIGTERM) interrupts it.
        ssize_t received_payload_length = recvfrom(
            socket_fd,
            received_payload,
            sizeof(received_payload),
            0,
            (struct sockaddr *)&sender_address,
            &address_length
        );

        // Check for failure.
        if (received_payload_length < 0) {
            if (errno != EINTR) {
                perror("recvfrom() failed");
            }
            continue;
        }

        // Check to see if this would be the right length for a DSL Status message.
        if (received_payload_length != DSL_STATUS_LENGTH) {
            // Wait for another message as this is not a DSL Status message.
            continue;
        }

        char sender_ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &sender_address.sin_addr, sender_ip, sizeof(sender_ip)) == NULL) {
            snprintf(sender_ip, sizeof(sender_ip), "unknown");
        }

        // Notify user a message has been received.
        printf(
            "Received UDP Datagram from %s of correct size; using MAC Address %02X:%02X:%02X:%02X:%02X:%02X to decrypt contents:\n",
            sender_ip,
            mac_address.ether_addr_octet[0],
            mac_address.ether_addr_octet[1],
            mac_address.ether_addr_octet[2],
            mac_address.ether_addr_octet[3],
            mac_address.ether_addr_octet[4],
            mac_address.ether_addr_octet[5]
        );

        // Perform the decryption.
        struct DslStatus dsl_status;
        if (decrypt_dsl_status(&mac_address, received_payload, &dsl_status) == 0) {
            assert(sizeof(dsl_status) == DSL_STATUS_LENGTH);

            // Convert the wan_type bytes to host byte order first.
            uint32_t raw_wan_type = ntohl(dsl_status.wan_type);

            // Check the WAN type is valid.
            if (raw_wan_type != ADSL && raw_wan_type != VDSL && raw_wan_type != GFAST) {
                // Notify the user the decrypted payload failed validation.
                fprintf(stderr, "%s* Message failed WAN Type validation, check decryption key.\n\n", DEBUG ? "\n" : " ");

                // Wait for another message as this is not a valid DSL Status message.
                continue;
            }

            // Convert the wan_type byte to a WanType enum.
            enum WanType wan_type = (enum WanType)raw_wan_type;

            // Output to console.
            print_dsl_status(wan_type, &dsl_status);
        } else {
            // Notify the user of decryption failure.
            fprintf(stderr, "%s* Message failed to decrypt, check decryption key.\n\n", DEBUG ? "\n" : " ");
        }
    }

    // Ensure the socket is closed properly.
    close(socket_fd);

    // Return success.
    return EXIT_SUCCESS;
}

int main(int argc, char *argv[]) {
    // Check whether the user has supplied a source MAC address.
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <MAC Address of Vigor™ DSL Modem>\n\n"
                        "e.g. %s aa:bb:cc:dd:ee:ff\n", argv[0], argv[0]);
        return EXIT_FAILURE;
    }

    // Start listening for data.
    int result = receive_data(argv[1]);

    // Notify the user if the program completed cleanly.
    if (result == EXIT_SUCCESS) {
        printf("\nThe program completed successfully.\n");
    }

    return result;
}
