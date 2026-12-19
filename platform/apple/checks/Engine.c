#include "Bridge.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdatomic.h>
#include <windows.h>
static atomic_int flags[16];
static atomic_int active;
void mock_set(int key,int n){atomic_store(&flags[key],n);}
int mock_get(int key){return atomic_load(&flags[key]);}
void corduit_init(void){++flags[0];}
CorduitResponse corduit_call(const char* method, const char* args){
    CorduitResponse r = {0, _strdup("result")};
    if (!strcmp(method, "start_proxy_from_yaml")) {
        assert(args && strstr(args,"yaml_config") && strstr(args,"\\\"hello\\\"\\n"));
        ++flags[1];
        r.code=flags[2];
    } else {assert(!strcmp(method,"stop_proxy"));assert(!active);++flags[3];}
    return r;
}
void corduit_string_free(char* p){assert(p);free(p);++flags[4];}
uint64_t corduit_packet_flow_start(int32_t mode,uint16_t mtu){assert(mode==3 && mtu==1310);assert(!active);if(flags[5])return 0;active=++flags[6];return active;}
int32_t corduit_packet_flow_submit(uint64_t id,const uint8_t* data,size_t len){assert(active==id);assert(len && (data[0]==0x45 || data[0]==0x60));++flags[7];if(flags[8])return 0;++flags[9];return 1;}
int32_t corduit_packet_flow_read(uint64_t id,uint8_t *out,size_t cap,uint32_t timeout){
    assert(cap>=65535);if(id!=active || flags[10])return -1;
    if(flags[11]>0){memset(out,0,40);out[0]=--flags[11] ? 0x45 : 0x60;return 40;}
    if(timeout) Sleep(3);
    return 0;
}
int32_t corduit_packet_flow_stop(uint64_t id){assert(active==id);active=0;++flags[12];return 0;}
