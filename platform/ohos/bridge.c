#include <napi/native_api.h>
#include <stdbool.h>
#include <stdlib.h>
#include "corduit_vpn.h"

static napi_value failure(napi_env env, const char *message)
{
    napi_throw_error(env, NULL, message);
    return NULL;
}

static napi_value start(napi_env env, napi_callback_info info)
{
    napi_value args[2], result;
    size_t count = 2, length = 0, copied = 0;
    int32_t fd = -1;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        napi_get_value_int32(env, args[0], &fd) != napi_ok || fd < 0 ||
        napi_get_value_string_utf8(env, args[1], NULL, 0, &length) != napi_ok ||
        length == 0 || length > 16 * 1024 * 1024)
    {
        return failure(env, "Invalid VPN descriptor or profile");
    }
    char *text = malloc(length + 1);
    if (!text)
        return failure(env, "VPN profile allocation failed");
    uint64_t id = 0;
    if (napi_get_value_string_utf8(env, args[1], text, length + 1, &copied) == napi_ok && copied == length)
    {
        corduit_init();
        id = corduit_ohos_extension_start(fd, (const uint8_t *)text, length);
    }
    volatile char *secret = text;
    for (size_t i = 0; i < length; ++i)
        secret[i] = 0;
    free(text);
    if (!id)
        return failure(env, "Cannot start Corduit VPN");
    if (napi_create_bigint_uint64(env, id, &result) != napi_ok)
    {
        corduit_ohos_extension_stop(id);
        return failure(env, "Cannot return VPN session");
    }
    return result;
}

static napi_value stop(napi_env env, napi_callback_info info)
{
    napi_value arg, result;
    size_t count = 1;
    uint64_t id;
    bool exact;
    if (napi_get_cb_info(env, info, &count, &arg, NULL, NULL) != napi_ok || count != 1 ||
        napi_get_value_bigint_uint64(env, arg, &id, &exact) != napi_ok || !exact || !id ||
        corduit_ohos_extension_stop(id) != 0)
    {
        return failure(env, "VPN session expired or cleanup failed");
    }
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static napi_value initialize(napi_env env, napi_value exports)
{
    napi_property_descriptor methods[] = {
        {"start", NULL, start, NULL, NULL, NULL, napi_default, NULL},
        {"stop", NULL, stop, NULL, NULL, NULL, napi_default, NULL}};
    if (napi_define_properties(env, exports, 2, methods) != napi_ok)
    {
        return failure(env, "Cannot register Corduit VPN methods");
    }
    return exports;
}

static napi_module module = {
    .nm_version = 1,
    .nm_register_func = initialize,
    .nm_modname = "corduit_vpn"};

__attribute__((constructor)) static void register_module(void)
{
    napi_module_register(&module);
}
