#include "corduit.h"
#include "corduit_vpn.h"

#include <assert.h>
#include <string.h>

int main(void) {
    corduit_init();

    char *version = corduit_api_version();
    assert(version && *version);
    corduit_string_free(version);

    char *methods = corduit_methods();
    assert(methods && strstr(methods, "get_version"));
    corduit_string_free(methods);

    CorduitResponse success = corduit_call("get_version", NULL);
    assert(success.code == 0 && success.data && *success.data == '"');
    corduit_string_free(success.data);

    CorduitResponse invalid = corduit_call("get_version", "[]");
    assert(invalid.code != 0 && invalid.data && strstr(invalid.data, "arguments"));
    corduit_string_free(invalid.data);

    CorduitResponse unknown = corduit_call("get_version", "{\"extra\":true}");
    assert(unknown.code != 0 && unknown.data && strstr(unknown.data, "unknown argument"));
    corduit_string_free(unknown.data);

    CorduitBinaryResponse binary = corduit_call_binary("get_version", NULL, 0);
    assert(binary.code == 0 && binary.data && binary.len > 0);
    corduit_binary_free(binary);

    CorduitBinaryResponse rejected = corduit_call_binary("get_version", NULL, 1);
    assert(rejected.code != 0 && rejected.data && rejected.len > 0);
    corduit_binary_free(rejected);
    return 0;
}
