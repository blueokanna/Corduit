// WDK ALE callouts. The engine owns a dynamic BFE session with the image,
// protocol and interface conditions. No user-mode round trip at classify time.
#include <ntddk.h>
#define NDIS630 1
#include <ndis.h>
#include <fwpmk.h>
#include <fwpsk.h>

// Keep these in sync with PROCESS_CALLOUTS and REDIRECT_CALLOUTS in wfp.rs.
static const GUID keys[] = {
    {0x10709ea8, 0x044d, 0x4163, {0xa3, 0x8a, 0x24, 0x7d, 0x91, 0x48, 0x22, 0x04}},
    {0x10709ea8, 0x044d, 0x4163, {0xa3, 0x8a, 0x24, 0x7d, 0x91, 0x48, 0x22, 0x06}},
    {0x10709ea8, 0x044d, 0x4163, {0xa3, 0x8a, 0x24, 0x7d, 0x91, 0x48, 0x23, 0x04}},
    {0x10709ea8, 0x044d, 0x4163, {0xa3, 0x8a, 0x24, 0x7d, 0x91, 0x48, 0x23, 0x06}},
};

static const GUID provider = {0x10709ea8, 0x044d, 0x4163, {0xa3, 0x8a, 0x24, 0x7d, 0x91, 0x48, 0x23, 0xff}};
static HANDLE redirectHandle;

static UINT32 callouts[RTL_NUMBER_OF(keys)];
static ULONG registered;

static void NTAPI classify(
    const FWPS_INCOMING_VALUES0 *values,
    const FWPS_INCOMING_METADATA_VALUES0 *metadata,
    void *data,
    const void *context,
    const FWPS_FILTER1 *filter,
    UINT64 flow,
    FWPS_CLASSIFY_OUT0 *result)
{
    UNREFERENCED_PARAMETER(values);
    UNREFERENCED_PARAMETER(data);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(flow);
    if (!(result->rights & FWPS_RIGHT_ACTION_WRITE))
    {
        return;
    }
    result->actionType = FWP_ACTION_CONTINUE;
    if (FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_PROCESS_ID) &&
        metadata->processId == filter->context)
    {
        result->actionType = FWP_ACTION_BLOCK;
        result->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

static NTSTATUS NTAPI notify(
    FWPS_CALLOUT_NOTIFY_TYPE event,
    const GUID *key,
    FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(key);
    if (event == FWPS_CALLOUT_NOTIFY_ADD_FILTER &&
        (filter->context == 0 || filter->context > MAXULONG))
    {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

typedef struct {
    ULONG version;
    ULONG pid;
    ULONG engine;
    ULONG port4;
    ULONG port6;
} POLICY;

// Never expose sockaddr padding or a kernel pointer to the accepting socket.
typedef struct {
    UCHAR magic[4];
    ULONG pid;
    USHORT port;
    UCHAR family;
    UCHAR reserved;
    UCHAR address[16];
} ORIGINAL;

C_ASSERT(sizeof(POLICY) == 20);
C_ASSERT(sizeof(ORIGINAL) == 28);

static BOOLEAN policyOf(const FWPS_FILTER1 *filter, POLICY *policy)
{
    if (!filter->providerContext || filter->providerContext->type != FWPM_GENERAL_CONTEXT)
        return FALSE;
    const FWP_BYTE_BLOB *blob = filter->providerContext->dataBuffer;
    if (!blob || !blob->data || blob->size != sizeof(*policy))
        return FALSE;
    RtlCopyMemory(policy, blob->data, sizeof(*policy));
    return policy->version == 1 && policy->pid && policy->engine && policy->pid != policy->engine &&
           policy->port4 && policy->port4 <= MAXUSHORT && policy->port6 && policy->port6 <= MAXUSHORT;
}

static NTSTATUS NTAPI notifyRedirect(FWPS_CALLOUT_NOTIFY_TYPE event, const GUID *key, FWPS_FILTER1 *filter)
{
    POLICY policy;
    UNREFERENCED_PARAMETER(key);
    if (event == FWPS_CALLOUT_NOTIFY_ADD_FILTER && !policyOf(filter, &policy))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

static void NTAPI redirectTcp(
    const FWPS_INCOMING_VALUES0 *values,
    const FWPS_INCOMING_METADATA_VALUES0 *metadata,
    void *data,
    const void *context,
    const FWPS_FILTER1 *filter,
    UINT64 flow,
    FWPS_CLASSIFY_OUT0 *result)
{
    POLICY policy;
    UINT64 handle;
    FWPS_CONNECT_REQUEST0 *request;
    UNREFERENCED_PARAMETER(flow);
    if (!(result->rights & FWPS_RIGHT_ACTION_WRITE))
        return;
    result->actionType = FWP_ACTION_CONTINUE;
    if (!data || !context || !policyOf(filter, &policy) ||
        !FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_PROCESS_ID) ||
        metadata->processId != policy.pid)
        return;
    if (FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE) &&
        metadata->redirectRecords &&
        FwpsQueryConnectionRedirectState0(metadata->redirectRecords, redirectHandle, NULL) !=
            FWPS_CONNECTION_NOT_REDIRECTED)
        return;

    if (!NT_SUCCESS(FwpsAcquireClassifyHandle0((void *)context, 0, &handle)))
        return;
    if (NT_SUCCESS(FwpsAcquireWritableLayerDataPointer0(handle, filter->filterId, 0, (void **)&request, result)))
    {
        SOCKADDR_STORAGE *remote = &request->remoteAddressAndPort;
        const BOOLEAN v4 = values->layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V4;
        // A scoped link-local address cannot be represented by the v1 ABI.
        // Keep its interface selection intact. Never overwrite another proxy's context.
        if (remote->ss_family == (v4 ? AF_INET : AF_INET6) && !request->localRedirectContext &&
            (v4 || !IN6_IS_ADDR_LINKLOCAL(&((SOCKADDR_IN6 *)remote)->sin6_addr)))
        {
            ORIGINAL *original = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*original), 'rdCC');
            if (original)
            {
                RtlCopyMemory(original->magic, "CDR1", 4);
                original->pid = policy.pid;
                if (v4)
                {
                    SOCKADDR_IN *dst = (SOCKADDR_IN *)remote;
                    original->family = 4;
                    original->port = dst->sin_port;
                    RtlCopyMemory(original->address, &dst->sin_addr, 4);
                    dst->sin_addr.s_addr = RtlUlongByteSwap(0x7f000001);
                    dst->sin_port = RtlUshortByteSwap((USHORT)policy.port4);
                }
                else
                {
                    SOCKADDR_IN6 *dst = (SOCKADDR_IN6 *)remote;
                    original->port = dst->sin6_port;
                    if (IN6_IS_ADDR_V4MAPPED(&dst->sin6_addr))
                    {
                        // Dual-mode Winsock sockets must keep a mapped v4 peer.
                        original->family = 4;
                        RtlCopyMemory(original->address, &dst->sin6_addr.u.Byte[12], 4);
                        dst->sin6_addr.u.Byte[12] = 127;
                        dst->sin6_addr.u.Byte[13] = 0;
                        dst->sin6_addr.u.Byte[14] = 0;
                        dst->sin6_addr.u.Byte[15] = 1;
                        dst->sin6_port = RtlUshortByteSwap((USHORT)policy.port4);
                    }
                    else
                    {
                        original->family = 6;
                        RtlCopyMemory(original->address, &dst->sin6_addr, 16);
                        RtlZeroMemory(&dst->sin6_addr, sizeof(dst->sin6_addr));
                        dst->sin6_addr.u.Byte[15] = 1;
                        dst->sin6_port = RtlUshortByteSwap((USHORT)policy.port6);
                    }
                    dst->sin6_flowinfo = 0;
                    dst->sin6_scope_id = 0;
                }
                request->localRedirectTargetPID = policy.engine;
                request->localRedirectHandle = redirectHandle;
                request->localRedirectContext = original;
                request->localRedirectContextSize = sizeof(*original);
                result->actionType = FWP_ACTION_PERMIT;
                result->rights |= FWPS_RIGHT_ACTION_WRITE;
            }
        }
        FwpsApplyModifiedLayerData0(handle, request, 0);
    }
    FwpsReleaseClassifyHandle0(handle);
}

static DRIVER_UNLOAD unload;
static void unload(PDRIVER_OBJECT driver)
{
    while (registered != 0)
    {
        FwpsCalloutUnregisterById0(callouts[--registered]);
    }
    if (redirectHandle)
    {
        FwpsRedirectHandleDestroy0(redirectHandle);
        redirectHandle = NULL;
    }
    IoDeleteDevice(driver->DeviceObject);
}

DRIVER_INITIALIZE DriverEntry;
_Use_decl_annotations_
    NTSTATUS
    DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    PDEVICE_OBJECT device = NULL;
    UNREFERENCED_PARAMETER(registryPath);
    NTSTATUS status = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_NETWORK,
                                     FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(status))
    {
        return status;
    }
    status = FwpsRedirectHandleCreate0(&provider, 0, &redirectHandle);
    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(device);
        return status;
    }
    while (registered < RTL_NUMBER_OF(keys))
    {
        FWPS_CALLOUT1 callout = {0};
        callout.calloutKey = keys[registered];
        callout.classifyFn = registered < 2 ? classify : redirectTcp;
        callout.notifyFn = registered < 2 ? notify : notifyRedirect;
        status = FwpsCalloutRegister1(device, &callout, &callouts[registered]);
        if (!NT_SUCCESS(status))
        {
            unload(driver);
            return status;
        }
        ++registered;
    }
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    driver->DriverUnload = unload;
    return STATUS_SUCCESS;
}
