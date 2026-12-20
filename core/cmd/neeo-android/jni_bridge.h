#ifndef NEEO_JNI_BRIDGE_H
#define NEEO_JNI_BRIDGE_H

#include <stdint.h>

int   android_protect_fd(int fd);
char* android_diagnostic_network(int fd);
int   android_open_tun(const char* tun_json);
void  android_close_tun(void);
char* android_before_start(void);
char* android_get_system_dns(void);
char* android_get_interfaces_json(void);
char* android_find_connection_owner(int proto, const char* src_ip, int src_port, const char* dst_ip, int dst_port);
void  android_start_default_interface_monitor(void);
void  android_stop_default_interface_monitor(void);
void  android_on_status_changed(const char* state, const char* node, const char* mode);
void  android_open_external_url(const char* url);
char* android_list_apps_json(void);
int   android_is_ignoring_battery_optimizations(void);
void  android_request_ignore_battery_optimizations(void);
char* android_install_apk(const char* apk_path);

#endif
