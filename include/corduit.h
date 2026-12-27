#ifndef CORDUIT_H
#define CORDUIT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int32_t code;
    char *data;
} CorduitResponse;

typedef struct {
    int32_t code;
    uint8_t *data;
    size_t len;
} CorduitBinaryResponse;

/* All returned buffers are read-only to callers. Release each once using its
 * matching Corduit function, with its original pointer and length. */
void corduit_init(void);

/* The caller frees both returned strings with corduit_string_free. */
char *corduit_api_version(void);
char *corduit_methods(void);

/* Borrow UTF-8 C strings for this synchronous call. args_json may be NULL
 * for methods with no arguments. Code 0 returns JSON. Other codes return
 * UTF-8 error text. Release data with corduit_string_free on every path. */
CorduitResponse corduit_call(const char *method, const char *args_json);
void corduit_string_free(char *data);

/* Borrow len bytes for this synchronous call. Use NULL and 0 for no arguments.
 * Code 0 returns RustBinary. Other codes return UTF-8 error text. len is the
 * exact output size. Release the complete response once with corduit_binary_free. */
CorduitBinaryResponse corduit_call_binary(const char *method, const uint8_t *payload, size_t len);
void corduit_binary_free(CorduitBinaryResponse response);

#ifdef __cplusplus
}
#endif
#endif
