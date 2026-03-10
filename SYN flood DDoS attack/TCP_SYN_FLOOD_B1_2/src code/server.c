// save as server_win.c
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <winsock2.h>
#include <time.h>
#include <process.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>

// CPU monitoring globals
#define CPU_INTERVAL_MS 100
#define CPU_OUTPUT_FILE "cpu_usage_win.csv"
volatile int cpu_monitoring = 1;

// Helper to get CPU usage percentage
double get_cpu_usage() {
    static FILETIME prev_idle = {0}, prev_kernel = {0}, prev_user = {0};
    FILETIME idle, kernel, user;
    if (!GetSystemTimes(&idle, &kernel, &user)) return -1.0;
    uint64_t idle_time = ((uint64_t)idle.dwLowDateTime | ((uint64_t)idle.dwHighDateTime << 32));
    uint64_t kernel_time = ((uint64_t)kernel.dwLowDateTime | ((uint64_t)kernel.dwHighDateTime << 32));
    uint64_t user_time = ((uint64_t)user.dwLowDateTime | ((uint64_t)user.dwHighDateTime << 32));
    uint64_t prev_idle_time = ((uint64_t)prev_idle.dwLowDateTime | ((uint64_t)prev_idle.dwHighDateTime << 32));
    uint64_t prev_kernel_time = ((uint64_t)prev_kernel.dwLowDateTime | ((uint64_t)prev_kernel.dwHighDateTime << 32));
    uint64_t prev_user_time = ((uint64_t)prev_user.dwLowDateTime | ((uint64_t)prev_user.dwHighDateTime << 32));
    uint64_t sys = (kernel_time - prev_kernel_time) + (user_time - prev_user_time);
    uint64_t idle_diff = idle_time - prev_idle_time;
    double cpu = sys ? (100.0 * (sys - idle_diff) / sys) : 0.0;
    prev_idle = idle; prev_kernel = kernel; prev_user = user;
    return cpu;
}

// Thread function for CPU monitoring
unsigned __stdcall monitor_cpu_usage(void *arg) {
    FILE *f = fopen(CPU_OUTPUT_FILE, "w");
    if (!f) return 0;
    fprintf(f, "Timestamp,CPU Usage (%%)\n");
    while (cpu_monitoring) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        double cpu = get_cpu_usage();
        fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d.%03d,%.2f\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, cpu);
        fflush(f);
        Sleep(CPU_INTERVAL_MS);
    }
    fclose(f);
    return 0;
}


#pragma comment(lib, "ws2_32.lib")


int defence = 0; // 1 = enable all defense mechanisms, 0 = disable

#define MAX_IPS 1024
#define MAX_IP_CONN_PER_SEC 20
#define DELAY_MS 500

typedef struct {
    char ip[32];
    int count;
    time_t last_sec;
    bool blacklisted;
} ip_entry_t;

ip_entry_t ip_table[MAX_IPS];
int ip_table_size = 0;

ip_entry_t* get_ip_entry(const char* ip) {
    for (int i = 0; i < ip_table_size; ++i) {
        if (strcmp(ip_table[i].ip, ip) == 0) return &ip_table[i];
    }
    if (ip_table_size < MAX_IPS) {
        strncpy(ip_table[ip_table_size].ip, ip, 31);
        ip_table[ip_table_size].ip[31] = '\0';
        ip_table[ip_table_size].count = 0;
        ip_table[ip_table_size].last_sec = 0;
        ip_table[ip_table_size].blacklisted = false;
        return &ip_table[ip_table_size++];
    }
    return NULL;
}

int main() {
    WSADATA wsa;
    SOCKET server_fd, new_socket;
    struct sockaddr_in address;
    int addrlen = sizeof(address);

    // ...existing code...

    // Initialize Winsock
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) {
        printf("WSAStartup failed. Error Code : %d\n", WSAGetLastError());
        return 1;
    }

    // Create socket
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == INVALID_SOCKET) {
        printf("Socket creation failed. Error Code : %d\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }

    // Set SO_REUSEADDR
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, (char *)&opt, sizeof(opt));

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(8081);

    // Bind
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) == SOCKET_ERROR) {
        printf("Bind failed. Error Code : %d\n", WSAGetLastError());
        closesocket(server_fd);
        WSACleanup();
        return 1;
    }

    // Listen
    if (listen(server_fd, 3) == SOCKET_ERROR) {
        printf("Listen failed. Error Code : %d\n", WSAGetLastError());
        closesocket(server_fd);
        WSACleanup();
        return 1;
    }

    printf("Listening for TCP connections on port 8081...\n");

    // Delay CPU monitoring start by 10 seconds after server is available
    Sleep(10000); // 10 seconds
    _beginthreadex(NULL, 0, monitor_cpu_usage, NULL, 0, NULL);

    int conn_count = 0;
    time_t start_time = time(NULL);
    const int SYN_FLOOD_THRESHOLD = 100; // connections per second
    const int MAX_UPTIME_SEC = 130;
    while (1) {
        new_socket = accept(server_fd, (struct sockaddr *)&address, &addrlen);
        if (new_socket == INVALID_SOCKET) {
            printf("Accept failed. Error Code : %d\n", WSAGetLastError());
            continue;
        }
        char* ip_str = inet_ntoa(address.sin_addr);
        ip_entry_t* entry = get_ip_entry(ip_str);
        time_t now = time(NULL);
        if (defence == 1 && entry) {
            // Blacklist check
            if (entry->blacklisted) {
                printf("Blocked blacklisted IP: %s\n", ip_str);
                closesocket(new_socket);
                continue;
            }
            // Rate limiting
            if (entry->last_sec != now) {
                entry->count = 1;
                entry->last_sec = now;
            } else {
                entry->count++;
            }
            if (entry->count > MAX_IP_CONN_PER_SEC) {
                entry->blacklisted = true;
                printf("Blacklisting IP: %s\n", ip_str);
                closesocket(new_socket);
                continue;
            } else if (entry->count > MAX_IP_CONN_PER_SEC / 2) {
                printf("Artificial delay for IP: %s\n", ip_str);
                Sleep(DELAY_MS);
            }
        }
        conn_count++;
        printf("Accepted connection from %s:%d\n", ip_str, ntohs(address.sin_port));
        closesocket(new_socket); // Close connection immediately
        if (now - start_time >= MAX_UPTIME_SEC) {
            printf("Server uptime reached %d seconds. Shutting down.\n", MAX_UPTIME_SEC);
            cpu_monitoring = 0;
            break;
        }
        if (now != start_time) {
            if (defence == 1 && conn_count > SYN_FLOOD_THRESHOLD) {
                printf("SYN flood detected! Shutting down.\n");
                cpu_monitoring = 0; // Stop CPU monitoring
                break;
            }
            conn_count = 0;
            start_time = now;
        }
    }

    closesocket(server_fd);
    WSACleanup();
    return 0;
}