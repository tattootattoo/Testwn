#include <ntddk.h>
#include <wdmsec.h>
#include "wm_policy.h"

C_ASSERT(sizeof(wm_policy) == 4104);
#define IOCTL_SET_POLICY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_ACCESS)

static UNICODE_STRING g_Device = RTL_CONSTANT_STRING(L"\\Device\\WmAgent");
static UNICODE_STRING g_Link = RTL_CONSTANT_STRING(L"\\DosDevices\\WmAgent");
static wm_policy g_Policy;           /* empty: nothing blocked */
static EX_PUSH_LOCK g_Lock;

static VOID OnProcess(PEPROCESS Process, HANDLE Pid, PPS_CREATE_NOTIFY_INFO Info)
{
    int blocked;
    UNREFERENCED_PARAMETER(Process);
    if (!Info || !Info->ImageFileName) return;   /* exit, or name unavailable */

    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_Lock);
    blocked = wm_blocked(&g_Policy, (const wm_char *)Info->ImageFileName->Buffer,
                         Info->ImageFileName->Length / sizeof(WCHAR));
    ExReleasePushLockShared(&g_Lock);
    KeLeaveCriticalRegion();

    if (blocked) {
        Info->CreationStatus = STATUS_ACCESS_DENIED;
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                   "wm: blocked pid %p %wZ\n", Pid, Info->ImageFileName);
    }
}

static NTSTATUS Complete(PIRP Irp, NTSTATUS Status)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS OnCreateClose(PDEVICE_OBJECT Device, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Device);
    return Complete(Irp, STATUS_SUCCESS);
}

static NTSTATUS OnControl(PDEVICE_OBJECT Device, PIRP Irp)
{
    PIO_STACK_LOCATION s = IoGetCurrentIrpStackLocation(Irp);
    const wm_policy *in = (const wm_policy *)Irp->AssociatedIrp.SystemBuffer;
    UNREFERENCED_PARAMETER(Device);

    if (s->Parameters.DeviceIoControl.IoControlCode != IOCTL_SET_POLICY)
        return Complete(Irp, STATUS_INVALID_DEVICE_REQUEST);
    if (s->Parameters.DeviceIoControl.InputBufferLength != sizeof(wm_policy) || !wm_valid(in))
        return Complete(Irp, STATUS_INVALID_PARAMETER);

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_Lock);
    RtlCopyMemory(&g_Policy, in, sizeof(g_Policy));
    ExReleasePushLockExclusive(&g_Lock);
    KeLeaveCriticalRegion();
    return Complete(Irp, STATUS_SUCCESS);
}

static VOID OnUnload(PDRIVER_OBJECT Driver)
{
    PsSetCreateProcessNotifyRoutineEx(OnProcess, TRUE);
    IoDeleteSymbolicLink(&g_Link);
    IoDeleteDevice(Driver->DeviceObject);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
    PDEVICE_OBJECT device;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializePushLock(&g_Lock);

    /* Only SYSTEM and Administrators may open the device. */
    status = IoCreateDeviceSecure(Driver, 0, &g_Device, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, NULL, &device);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&g_Link, &g_Device);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(device); return status; }

    Driver->MajorFunction[IRP_MJ_CREATE] = OnCreateClose;
    Driver->MajorFunction[IRP_MJ_CLOSE] = OnCreateClose;
    Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = OnControl;
    Driver->DriverUnload = OnUnload;

    /* Requires linking with /INTEGRITYCHECK. */
    status = PsSetCreateProcessNotifyRoutineEx(OnProcess, FALSE);
    if (!NT_SUCCESS(status)) { IoDeleteSymbolicLink(&g_Link); IoDeleteDevice(device); }
    return status;
}
