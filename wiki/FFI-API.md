# FFI API（C ABI，供 Flutter / 原生）

Flutter、Kotlin、Swift 和 C/C++ 宿主使用同一组 C ABI 符号。C 与 C++ 直接包含公共头文件。`corduit_api_version()` 返回 ABI 版本，`corduit_methods()` 返回当前构建支持的方法名 JSON 数组，两者均由 `corduit_string_free()` 释放。[corduit.h](../include/corduit.h)

## 符号总表

```c
// 响应结构体（内存布局固定，repr(C)）
typedef struct {
    int32_t code;   // 0=成功，非 0=错误
    char*   data;   // 成功: JSON 字符串；失败: 错误消息。用完调 corduit_string_free
} CorduitResponse;

typedef struct {
    int32_t  code;
    uint8_t* data;  // rustbinary 字节
    size_t   len;
} CorduitBinaryResponse;

// 入口
CorduitResponse       corduit_call(const char* method, const char* args_json);
CorduitBinaryResponse corduit_call_binary(const char* method, const uint8_t* payload, size_t len);
void                corduit_init(void);
char*               corduit_api_version(void);   // 用完 corduit_string_free
char*               corduit_methods(void);       // 方法名 JSON 数组，用完 corduit_string_free
void                corduit_string_free(char* ptr);
void                corduit_binary_free(CorduitBinaryResponse resp);
```

Apple 平台另提供 `corduit_packet_flow_start_proxy`、`corduit_packet_flow_start`、`corduit_packet_flow_submit`、`corduit_packet_flow_read` 和 `corduit_packet_flow_stop`。这些符号仅用于扩展进程，签名及缓冲区约定见 [corduit_vpn.h](../include/corduit_vpn.h)，集成步骤见 [Apple Packet Tunnel](Apple-Packet-Tunnel.md)。

## 调用约定

1. `args_json` 是命名参数对象，例如 `{"outbound_name":"ss-jp","timeout_ms":3000}`。无参数时可传 `NULL`、`null` 或 `{}`，二进制入口也接受 `NULL` 和长度 `0`。JSON 和 RustBinary 入口拒绝未知参数、数组、非空标量和任何对象内的重复键。
2. 返回的 `data` 供调用方只读。用原始指针及长度调用对应的 `corduit_string_free` 或 `corduit_binary_free`，每份响应释放一次。
3. `corduit_call*` 可从任意线程同步调用。输入缓冲区须在调用返回前保持有效。
4. 支持展开的构建会捕获请求处理中的 panic，并返回非零错误码。

`corduit_call` 失败时返回 UTF-8 错误文本，内嵌 NUL 会写成可见的 `\u0000`。二进制入口通过 `len` 指明错误文本长度。

FFI 配置按各层结构校验字段，未知字段会报错。协议专属的 `options` 使用编码为字符串的 JSON 对象，并由对应协议校验。入站选项不能包含 `type`、`tag`、`listen`、`port`，出站选项不能包含 `type`、`tag`、`server`、`port`。`general.mode`、`general.log_level` 和 `dns.enhanced_mode` 使用内核的枚举解析规则，`warn` 和 `warning` 等价，未知取值会报错。

Windows x64 和 Ubuntu x86_64 上，同一份合约测试以 C11 和 C++17 分别链接动态库并运行，覆盖版本、方法列表、未知参数拒绝和响应释放。Linux CI 使用 `cargo rustc --locked --lib --crate-type cdylib` 构建动态库后运行两种调用方式。[合约测试](../tests/ffi_contract.c) · [CI 工作流](../.github/workflows/ci.yml)

## C 语言示例

```c
#include "corduit.h"
#include <stdio.h>

int main(void) {
    corduit_init();

    // 1) 获取版本
    CorduitResponse r = corduit_call("get_version", NULL);
    if (r.code == 0) {
        printf("version: %s\n", r.data);
    }
    corduit_string_free(r.data);

    // 2) 带参数调用
    const char* args = "{\"outbound_name\":\"ss-jp\",\"timeout_ms\":3000}";
    CorduitResponse r2 = corduit_call("test_outbound_latency", args);
    if (r2.code == 0) {
        printf("latency result: %s\n", r2.data);
    }
    corduit_string_free(r2.data);

    // 3) 动态发现方法
    char* methods = corduit_methods();
    printf("methods: %s\n", methods);
    corduit_string_free(methods);
    return 0;
}
```

## Dart / Flutter 示例

用 `dart:ffi` 直接绑定：

```dart
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'package:ffi/ffi.dart';

final class FfiResponse extends Struct {
  @Int32() external int code;
  external Pointer<Utf8> data;
}

// `corduit_call` returns the struct **by value** — not a pointer to it.
typedef _Call = FfiResponse Function(Pointer<Utf8>, Pointer<Utf8>);

late final DynamicLibrary _lib = Platform.isAndroid
    ? DynamicLibrary.open('libcorduit.so')
    : DynamicLibrary.process();

final _call = _lib.lookupFunction<_Call, _Call>('corduit_call');
final _free = _lib.lookupFunction<Void Function(Pointer<Utf8>), void Function(Pointer<Utf8>)>('corduit_string_free');

/// JSON payload on success; throws with the message on failure.
String? invoke(String method, [Map<String, Object?>? args]) {
  final m = method.toNativeUtf8();
  final a = (args == null) ? nullptr : jsonEncode(args).toNativeUtf8();
  final resp = _call(m, a);
  malloc.free(m);
  if (a != nullptr) malloc.free(a);

  // `data` is heap memory owned by the caller, on success and failure alike;
  // the struct itself is a by-value copy and owns nothing further.
  final data = resp.data;
  final text = data == nullptr ? null : data.toDartString();
  if (data != nullptr) _free(data);
  if (resp.code != 0) {
    throw StateError(text ?? 'corduit_call failed with code ${resp.code}');
  }
  return text;
}

void main() {
  final version = invoke('get_version');
  print(version);
}
```

> 注意：Dart FFI 里 `FfiResponse` 要按 C 布局定义；`corduit_call` 按值返回结构体，返回的 `data`
> 指针无论 `code` 是否为 0 都要 `corduit_string_free`（结构体本身不额外分配内存）。

## 二进制通道（rustbinary）

`corduit_call_binary` 单独接收方法名。使用 `rustbinary::serialize` 对参数对象（`nextjson::Value`）编码，并传入其地址及长度。无参数调用可传入空指针和零长度。解码器限制请求字节数、集合大小和嵌套深度，并拒绝尾随字节。当响应 `code == 0` 时，使用 `rustbinary::deserialize` 解码；其他响应携带 UTF-8 错误文本。两类返回缓冲区均通过 `corduit_binary_free` 释放。

Kotlin 与 Swift 客户端可以通过 JSON 接口 `corduit_call` 调用同一组方法。JSON 和 RustBinary 共用分发表。

## 方法列表

方法、参数和返回类型见[方法参考](Methods-Reference.md)。当前 `CORDUIT_METHODS` 注册 88 个方法，宿主可通过 `corduit_methods()` 查询已链接版本的实际列表。
