# FFI API（C ABI，供 Flutter / 原生）

手写的 C ABI，无 `flutter_rust_bridge`、无代码生成。Flutter/Dart、Kotlin、Swift、C/C++ 直接按下面的符号绑定。

## 符号总表

```c
// 响应结构体（内存布局固定，repr(C)）
typedef struct {
    int32_t code;   // 0=成功，非 0=错误
    char*   data;   // 成功: JSON 字符串；失败: 错误消息。用完调 corduit_string_free
} FfiResponse;

typedef struct {
    int32_t  code;
    uint8_t* data;  // rustbinary 字节
    size_t   len;
} FfiBinaryResponse;

// 入口
FfiResponse         corduit_call(const char* method, const char* args_json);
FfiBinaryResponse   corduit_call_binary(const char* method, const uint8_t* payload, size_t len);
void                corduit_init(void);
char*               corduit_api_version(void);   // 用完 corduit_string_free
char*               corduit_methods(void);       // 方法名 JSON 数组，用完 corduit_string_free
void                corduit_string_free(char* ptr);
void                corduit_binary_free(FfiBinaryResponse resp);
```

Apple 平台另提供 `corduit_packet_flow_start_proxy`、`corduit_packet_flow_start`、`corduit_packet_flow_submit`、`corduit_packet_flow_read` 和 `corduit_packet_flow_stop`。这些符号仅用于扩展进程，签名及缓冲区约定见 [corduit_vpn.h](../include/corduit_vpn.h)，集成步骤见 [Apple Packet Tunnel](Apple-Packet-Tunnel.md)。

## 调用约定

1. `args_json` 是命名参数对象，例如 `{"outbound_name":"ss-jp","timeout_ms":3000}`。无参数时可传 `NULL`、`null` 或 `{}`。JSON 和 RustBinary 入口均拒绝数组、非空标量以及同一对象内的重复键，包括嵌套对象。
2. 返回的 `data` 是**调用方负责释放**的堆内存（`corduit_string_free` / `corduit_binary_free`）。
3. 线程安全：内部是同步引擎（work-stealing 池 + 专用线程），无 async runtime；`corduit_call*` 可从任意线程调用。
4. **不会跨边界 panic**：内部 panic 会被捕获并转为 `code!=0` 的错误响应。

`corduit_call` 失败时返回 UTF-8 错误文本，内嵌 NUL 会写成可见的 `\u0000`。二进制入口通过 `len` 指明错误文本长度。

FFI 配置里的 `options` 是编码为字符串的 JSON 对象。入站选项不能包含 `type`、`tag`、`listen`、`port`，出站选项不能包含 `type`、`tag`、`server`、`port`。`general.mode`、`general.log_level` 和 `dns.enhanced_mode` 使用内核的枚举解析规则，`warn` 和 `warning` 等价，未知取值会报错。

## C 语言示例

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { int code; char* data; } FfiResponse;
extern FfiResponse corduit_call(const char*, const char*);
extern void corduit_init(void);
extern void corduit_string_free(char*);
extern char* corduit_methods(void);

int main(void) {
    corduit_init();

    // 1) 获取版本
    FfiResponse r = corduit_call("get_version", NULL);
    if (r.code == 0) {
        printf("version: %s\n", r.data);
    }
    corduit_string_free(r.data);

    // 2) 带参数调用
    const char* args = "{\"outbound_name\":\"ss-jp\",\"timeout_ms\":3000}";
    FfiResponse r2 = corduit_call("test_outbound_latency", args);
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

Kotlin/Swift 若没有 rustbinary 绑定，直接用 JSON 版 `corduit_call` 即可——两边共享同一张分发表。

## 方法列表

方法、参数和返回类型见[方法参考](Methods-Reference.md)。当前 `CORDUIT_METHODS` 注册 88 个方法，宿主可通过 `corduit_methods()` 查询已链接版本的实际列表。
