// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using JustDrop.App.Models;

namespace JustDrop.App.Services;

/// <summary>
/// Result wrapper pairing a typed RPC payload with a localized 3-part <see cref="UserFriendlyError"/>.
/// </summary>
public readonly record struct RpcCallResult<T>(bool Success, T? Value, UserFriendlyError? Error)
{
    public static RpcCallResult<T> Ok(T value) => new(true, value, null);
    public static RpcCallResult<T> Fail(UserFriendlyError error) => new(false, default, error);
}

/// <summary>
/// Wire-compatible Control Plane v1 JSON-RPC client over <c>\\.\pipe\JustDrop.Control.v1</c>.
/// Mirrors 4-byte LE length-prefixed framing and all 13 allowlisted methods from
/// <c>crates/justdrop-service/src/ipc.rs</c>, with graceful offline reconnection and
/// bilingual 3-part error mapping (zero raw Win32 hex codes exposed to users).
/// </summary>
public sealed class ControlPipeClient : IDisposable
{
    private static readonly TimeSpan DefaultCallTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan SlowCallTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan EnableRadioCallTimeout = TimeSpan.FromSeconds(60);
    private const int ConnectTimeoutMs = 1500;

    private readonly LocalizationService _localization;
    private readonly SemaphoreSlim _ioGate = new(1, 1);
    private NamedPipeClientStream? _pipe;
    private long _nextRequestId;
    private bool _disposed;

    public bool IsConnected => _pipe is { IsConnected: true };

    public event EventHandler<bool>? ConnectionStateChanged;

    public ControlPipeClient(LocalizationService localization)
    {
        _localization = localization;
    }

    // ========================================================================
    // All 29 Allowlisted Control Plane v1 RPC Methods
    // ========================================================================

    public Task<RpcCallResult<ServiceStatus>> GetStatusAsync(CancellationToken ct = default) =>
        CallAsync<ServiceStatus>(RpcMethods.GetStatus, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<DiagnosticsRpcResult>> RunDiagnosticsAsync(
        bool m1UsbOnly = false,
        string? locale = null,
        CancellationToken ct = default,
        bool allowExperimentalTier3 = false) =>
        CallAsync<DiagnosticsRpcResult>(
            RpcMethods.RunDiagnostics,
            new RunDiagnosticsParams
            {
                M1UsbOnly = m1UsbOnly,
                AllowExperimentalTier3 = allowExperimentalTier3,
                Locale = locale ?? _localization.CurrentLocale,
            },
            SlowCallTimeout,
            ct);

    public Task<RpcCallResult<ExportedDiagnosticsResult>> ExportRedactedDiagnosticsAsync(
        string? outputDir = null,
        string? locale = null,
        CancellationToken ct = default) =>
        CallAsync<ExportedDiagnosticsResult>(
            RpcMethods.ExportRedactedDiagnostics,
            new ExportRedactedDiagnosticsParams { Locale = locale ?? _localization.CurrentLocale, OutputDir = outputDir },
            SlowCallTimeout,
            ct);

    public Task<RpcCallResult<VisibilityStatusResult>> SetVisibilityAsync(
        ServiceVisibilityMode mode,
        ulong? durationSecs = null,
        CancellationToken ct = default) =>
        CallAsync<VisibilityStatusResult>(
            RpcMethods.SetVisibility,
            new SetVisibilityParams { Mode = mode, DurationSecs = durationSecs },
            DefaultCallTimeout,
            ct);

    /// <summary>
    /// Runs on an independent short-lived pipe so slow PCIe driver bind/re-enumeration
    /// (10–30s) never starves <c>_ioGate</c> for status polling or other RPCs.
    /// </summary>
    public Task<RpcCallResult<ServiceStatus>> EnableAirDropAsync(
        bool allowPcieTakeover = false,
        bool allowExperimentalTier3 = false,
        CancellationToken ct = default) =>
        CallIndependentAsync<ServiceStatus>(
            RpcMethods.EnableAirDrop,
            new EnableAirDropParams
            {
                AllowPcieTakeover = allowPcieTakeover,
                AllowExperimentalTier3 = allowExperimentalTier3,
            },
            EnableRadioCallTimeout,
            ct);

    /// <summary>
    /// Urgent control action routed on an independent short-lived pipe so it never queues behind slow RPCs.
    /// </summary>
    public Task<RpcCallResult<ServiceStatus>> DisableAirDropAsync(CancellationToken ct = default) =>
        CallIndependentAsync<ServiceStatus>(RpcMethods.DisableAirDrop, null, SlowCallTimeout, ct);

    public Task<RpcCallResult<List<PeerInfo>>> ListPeersAsync(CancellationToken ct = default) =>
        CallAsync<List<PeerInfo>>(RpcMethods.ListPeers, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<List<PendingOfferSummary>>> ListPendingTransfersAsync(CancellationToken ct = default) =>
        CallAsync<List<PendingOfferSummary>>(RpcMethods.ListPendingTransfers, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<WaitEventsResult>> WaitEventsAsync(
        ulong sinceSeq,
        ulong? timeoutMs = 10_000,
        CancellationToken ct = default)
    {
        var waitMs = Math.Clamp((long)(timeoutMs ?? 10_000), 0L, 30_000L);
        var callTimeout = TimeSpan.FromMilliseconds(waitMs + 5_000L);
        return CallAsync<WaitEventsResult>(
            RpcMethods.WaitEvents,
            new WaitEventsParams { SinceSeq = sinceSeq, TimeoutMs = timeoutMs },
            callTimeout,
            ct);
    }

    public Task<RpcCallResult<SetReceiveDirectoryResult>> SetReceiveDirectoryAsync(
        string path,
        CancellationToken ct = default) =>
        CallAsync<SetReceiveDirectoryResult>(
            RpcMethods.SetReceiveDirectory,
            new SetReceiveDirectoryParams { Path = path },
            DefaultCallTimeout,
            ct);

    /// <summary>
    /// Urgent control action routed on an independent short-lived pipe so accept clicks respond immediately.
    /// </summary>
    public Task<RpcCallResult<TransferActionResult>> AcceptTransferAsync(
        ulong transferId,
        CancellationToken ct = default) =>
        CallIndependentAsync<TransferActionResult>(
            RpcMethods.AcceptTransfer,
            new TransferIdParams { TransferId = transferId },
            DefaultCallTimeout,
            ct);

    /// <summary>
    /// Urgent control action routed on an independent short-lived pipe so decline clicks respond immediately.
    /// </summary>
    public Task<RpcCallResult<TransferActionResult>> DeclineTransferAsync(
        ulong transferId,
        CancellationToken ct = default) =>
        CallIndependentAsync<TransferActionResult>(
            RpcMethods.DeclineTransfer,
            new TransferIdParams { TransferId = transferId },
            DefaultCallTimeout,
            ct);

    /// <summary>
    /// Urgent control action routed on an independent short-lived pipe so cancel never waits behind SendFiles/EnableAirDrop.
    /// </summary>
    public Task<RpcCallResult<TransferActionResult>> CancelTransferAsync(
        ulong transferId,
        CancellationToken ct = default) =>
        CallIndependentAsync<TransferActionResult>(
            RpcMethods.CancelTransfer,
            new TransferIdParams { TransferId = transferId },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<SendFilesResult>> SendFilesAsync(
        string target,
        IReadOnlyList<string> paths,
        CancellationToken ct = default) =>
        CallAsync<SendFilesResult>(
            RpcMethods.SendFiles,
            new SendFilesParams { Target = target, Paths = new List<string>(paths) },
            SlowCallTimeout,
            ct);

    public Task<RpcCallResult<SendFilesResult>> SendUrlsAsync(
        string target,
        IReadOnlyList<string> urls,
        CancellationToken ct = default) =>
        CallAsync<SendFilesResult>(
            RpcMethods.SendUrls,
            new SendUrlsParams { Target = target, Urls = new List<string>(urls) },
            SlowCallTimeout,
            ct);

    public Task<RpcCallResult<SetDeviceNameResult>> SetDeviceNameAsync(
        string deviceName,
        CancellationToken ct = default) =>
        CallAsync<SetDeviceNameResult>(
            RpcMethods.SetDeviceName,
            new SetDeviceNameParams { DeviceName = deviceName },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<AutoReleasePolicyResult>> SetAutoReleasePolicyAsync(
        bool enabled,
        ulong idleSecs,
        CancellationToken ct = default) =>
        CallAsync<AutoReleasePolicyResult>(
            RpcMethods.SetAutoReleasePolicy,
            new SetAutoReleasePolicyParams { Enabled = enabled, IdleSecs = idleSecs },
            DefaultCallTimeout,
            ct);

    /// <summary>
    /// Urgent recovery action routed on an independent short-lived pipe so emergency Wi-Fi
    /// restoration is NEVER blocked behind an in-flight <c>EnableAirDrop</c> or <c>SendFiles</c>.
    /// </summary>
    public Task<RpcCallResult<RestoreReport>> RestoreWifiAsync(CancellationToken ct = default) =>
        CallIndependentAsync<RestoreReport>(RpcMethods.RestoreWifi, null, SlowCallTimeout, ct);

    public Task<RpcCallResult<ShutdownResult>> ShutdownAsync(CancellationToken ct = default) =>
        CallIndependentAsync<ShutdownResult>(RpcMethods.Shutdown, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<IdentityStatusDto>> GetIdentityStatusAsync(CancellationToken ct = default) =>
        CallAsync<IdentityStatusDto>(RpcMethods.GetIdentityStatus, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<IdentityStatusDto>> SignInIdentityAsync(
        SignInIdentityParams parameters,
        CancellationToken ct = default) =>
        CallAsync<IdentityStatusDto>(RpcMethods.SignInIdentity, parameters, DefaultCallTimeout, ct);

    public Task<RpcCallResult<SignOutIdentityResult>> SignOutIdentityAsync(CancellationToken ct = default) =>
        CallAsync<SignOutIdentityResult>(RpcMethods.SignOutIdentity, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<IdentityContactsResult>> ListContactsAsync(CancellationToken ct = default) =>
        CallAsync<IdentityContactsResult>(RpcMethods.ListContacts, null, DefaultCallTimeout, ct);

    public Task<RpcCallResult<TrustedContactDto>> AddContactAsync(
        string label,
        string identifier,
        string kind,
        string? defaultCountryCode = null,
        CancellationToken ct = default) =>
        CallAsync<TrustedContactDto>(
            RpcMethods.AddContact,
            new AddContactParams
            {
                Label = label,
                Identifier = identifier,
                Kind = kind,
                DefaultCountryCode = defaultCountryCode,
            },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<TrustedContactDto>> AddContactAsync(
        string label,
        string identifier,
        string kind,
        CancellationToken ct) =>
        AddContactAsync(label, identifier, kind, defaultCountryCode: null, ct);

    public Task<RpcCallResult<RemoveContactResult>> RemoveContactAsync(
        string hashHex,
        CancellationToken ct = default) =>
        CallAsync<RemoveContactResult>(
            RpcMethods.RemoveContact,
            new RemoveContactParams { HashHex = hashHex },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<OwnDeviceDto>> RegisterOwnDeviceAsync(
        string deviceName,
        string certPem,
        CancellationToken ct = default) =>
        CallAsync<OwnDeviceDto>(
            RpcMethods.RegisterOwnDevice,
            new RegisterOwnDeviceParams { DeviceName = deviceName, CertPem = certPem },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<RemoveOwnDeviceResult>> RemoveOwnDeviceAsync(
        string certFingerprintSha256,
        CancellationToken ct = default) =>
        CallAsync<RemoveOwnDeviceResult>(
            RpcMethods.RemoveOwnDevice,
            new RemoveOwnDeviceParams { CertFingerprintSha256 = certFingerprintSha256 },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<SetAutoAcceptOwnDevicesResult>> SetAutoAcceptOwnDevicesAsync(
        bool enabled,
        CancellationToken ct = default) =>
        CallAsync<SetAutoAcceptOwnDevicesResult>(
            RpcMethods.SetAutoAcceptOwnDevices,
            new SetAutoAcceptOwnDevicesParams { Enabled = enabled },
            DefaultCallTimeout,
            ct);

    public Task<RpcCallResult<StartBluetoothServiceResult>> StartBluetoothServiceAsync(
        CancellationToken ct = default) =>
        CallAsync<StartBluetoothServiceResult>(
            RpcMethods.StartBluetoothService,
            null,
            SlowCallTimeout,
            ct);

    // ========================================================================
    // Core Framed Request / Response Transport
    // ========================================================================

    private async Task<RpcCallResult<T>> CallAsync<T>(
        string method,
        object? parameters,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (_disposed)
        {
            return CreateOfflineFailure<T>();
        }

        using var callCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        callCts.CancelAfter(timeout);

        try
        {
            await _ioGate.WaitAsync(callCts.Token).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            return CreateOfflineFailure<T>();
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Timed out waiting on _ioGate while another RPC holds the shared pipe; do NOT reset _pipe.
            return CreatePipeBrokenFailure<T>();
        }

        var startedIo = false;
        try
        {
            if (_disposed)
            {
                return CreateOfflineFailure<T>();
            }

            var pipe = await EnsureConnectedAsync(callCts.Token).ConfigureAwait(false);
            var id = (ulong)Interlocked.Increment(ref _nextRequestId);
            var request = BuildRpcRequest(id, method, parameters);

            startedIo = true;
            await WriteFrameAsync(pipe, request, callCts.Token).ConfigureAwait(false);
            var response = await ReadFrameAsync<ControlRpcResponse>(pipe, callCts.Token).ConfigureAwait(false);
            return ParseRpcResponse<T>(response, id, onInvalidFrame: ResetConnection);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (startedIo)
            {
                ResetConnection();
            }
            throw;
        }
        catch (OperationCanceledException)
        {
            ResetConnection();
            return startedIo ? CreatePipeBrokenFailure<T>() : CreateOfflineFailure<T>();
        }
        catch (UnauthorizedAccessException)
        {
            ResetConnection();
            return CreatePermissionDeniedFailure<T>();
        }
        catch (TimeoutException)
        {
            ResetConnection();
            return CreateOfflineFailure<T>();
        }
        catch (IOException)
        {
            ResetConnection();
            return CreatePipeBrokenFailure<T>();
        }
        catch (JsonException)
        {
            ResetConnection();
            return CreateInvalidResponseFailure<T>();
        }
        catch (ObjectDisposedException)
        {
            ResetConnection();
            return CreateOfflineFailure<T>();
        }
        finally
        {
            try
            {
                _ioGate.Release();
            }
            catch (ObjectDisposedException)
            {
                // Ignore if disposed concurrently during shutdown
            }
        }
    }

    /// <summary>
    /// Executes an RPC over an independent short-lived Named Pipe connection without acquiring
    /// <see cref="_ioGate"/>, guaranteeing urgent actions (<c>RestoreWifi</c>, <c>CancelTransfer</c>,
    /// <c>AcceptTransfer</c>, <c>DeclineTransfer</c>, <c>DisableAirDrop</c>) and long-running
    /// <c>EnableAirDrop</c> never deadlock each other.
    /// </summary>
    private async Task<RpcCallResult<T>> CallIndependentAsync<T>(
        string method,
        object? parameters,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (_disposed)
        {
            return CreateOfflineFailure<T>();
        }

        using var callCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        callCts.CancelAfter(timeout);

        var startedIo = false;
        try
        {
            using var pipe = await OpenVerifiedPipeAsync(callCts.Token).ConfigureAwait(false);
            var id = (ulong)Interlocked.Increment(ref _nextRequestId);
            var request = BuildRpcRequest(id, method, parameters);

            startedIo = true;
            await WriteFrameAsync(pipe, request, callCts.Token).ConfigureAwait(false);
            var response = await ReadFrameAsync<ControlRpcResponse>(pipe, callCts.Token).ConfigureAwait(false);
            return ParseRpcResponse<T>(response, id, onInvalidFrame: null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return startedIo ? CreatePipeBrokenFailure<T>() : CreateOfflineFailure<T>();
        }
        catch (UnauthorizedAccessException)
        {
            return CreatePermissionDeniedFailure<T>();
        }
        catch (TimeoutException)
        {
            return CreateOfflineFailure<T>();
        }
        catch (IOException)
        {
            return CreatePipeBrokenFailure<T>();
        }
        catch (JsonException)
        {
            return CreateInvalidResponseFailure<T>();
        }
        catch (ObjectDisposedException)
        {
            return CreateOfflineFailure<T>();
        }
    }

    private static ControlRpcRequest BuildRpcRequest(ulong id, string method, object? parameters)
    {
        JsonElement? paramElement = parameters is null
            ? null
            : JsonSerializer.SerializeToElement(parameters, JustDropProtocol.WireJsonOptions);

        return new ControlRpcRequest
        {
            Version = JustDropProtocol.ControlRpcVersion,
            Id = id,
            Method = method,
            Params = paramElement,
        };
    }

    private RpcCallResult<T> ParseRpcResponse<T>(ControlRpcResponse? response, ulong expectedId, Action? onInvalidFrame)
    {
        if (response is null || response.Version != JustDropProtocol.ControlRpcVersion || response.Id != expectedId)
        {
            onInvalidFrame?.Invoke();
            return CreateInvalidResponseFailure<T>();
        }

        if (!response.Ok)
        {
            if (response.Error is not null)
            {
                return RpcCallResult<T>.Fail(_localization.FromRpcError(response.Error));
            }
            return CreateInvalidResponseFailure<T>();
        }

        if (response.Result is null)
        {
            return CreateInvalidResponseFailure<T>();
        }

        var value = response.Result.Value.Deserialize<T>(JustDropProtocol.WireJsonOptions);
        if (value is null)
        {
            return CreateInvalidResponseFailure<T>();
        }

        return RpcCallResult<T>.Ok(value);
    }

    private RpcCallResult<T> CreateOfflineFailure<T>() =>
        RpcCallResult<T>.Fail(
            _localization.CreateThreePartError(
                ServiceErrorCode.ServiceOffline,
                "ErrorOfflineWhat",
                "ErrorOfflineWhy",
                "ErrorOfflineFix"));

    private RpcCallResult<T> CreatePipeBrokenFailure<T>() =>
        RpcCallResult<T>.Fail(
            _localization.CreateThreePartError(
                ServiceErrorCode.IpcError,
                "ErrorPipeBrokenWhat",
                "ErrorPipeBrokenWhy",
                "ErrorPipeBrokenFix"));

    private RpcCallResult<T> CreatePermissionDeniedFailure<T>() =>
        RpcCallResult<T>.Fail(
            _localization.CreateThreePartError(
                ServiceErrorCode.SddlPolicyViolation,
                "ErrorPermissionDeniedWhat",
                "ErrorPermissionDeniedWhy",
                "ErrorPermissionDeniedFix"));

    private RpcCallResult<T> CreateInvalidResponseFailure<T>() =>
        RpcCallResult<T>.Fail(
            _localization.CreateThreePartError(
                ServiceErrorCode.IpcError,
                "ErrorInvalidResponseWhat",
                "ErrorInvalidResponseWhy",
                "ErrorInvalidResponseFix"));

    private async Task<NamedPipeClientStream> EnsureConnectedAsync(CancellationToken ct)
    {
        if (_pipe is { IsConnected: true })
        {
            return _pipe;
        }

        ResetConnection();
        var client = await OpenVerifiedPipeAsync(ct).ConfigureAwait(false);
        _pipe = client;
        ConnectionStateChanged?.Invoke(this, true);
        return client;
    }

    private static async Task<NamedPipeClientStream> OpenVerifiedPipeAsync(CancellationToken ct)
    {
        // SECURITY_IMPERSONATION matches crates/justdrop-service/src/ipc.rs WindowsNamedPipeClient
        // so LocalSystem can verify caller SID and per-user file ACLs (Issues #1, #15, #19).
        // Pairs with CONTROL_PIPE_SDDL granting IU 0x0012019F (including 0x0004 for PipeDirection.InOut).
        var client = new NamedPipeClientStream(
            serverName: ".",
            pipeName: JustDropProtocol.ControlPipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous,
            impersonationLevel: TokenImpersonationLevel.Impersonation);

        try
        {
            await client.ConnectAsync(ConnectTimeoutMs, ct).ConfigureAwait(false);
            // Issue #1/#8: Verify the pipe server is owned by NT AUTHORITY\SYSTEM (S-1-5-18) or
            // BUILTIN\Administrators (S-1-5-32-544) BEFORE sending any RPC frames, blocking
            // cross-user pipe-squatting impersonation attacks when JustDropService is stopped/restarting.
            VerifyPipeServerOwnerIsPrivileged(client);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static void VerifyPipeServerOwnerIsPrivileged(NamedPipeClientStream client)
    {
        var security = client.GetAccessControl();
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null
            || (!owner.IsWellKnown(WellKnownSidType.LocalSystemSid)
                && !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
        {
            throw new UnauthorizedAccessException(
                "Refused Control Pipe owned by untrusted account (expected SYSTEM or Administrators).");
        }
    }

    private void ResetConnection()
    {
        var wasConnected = _pipe is not null;
        if (_pipe is not null)
        {
            try { _pipe.Dispose(); } catch { /* ignore cleanup fault */ }
            _pipe = null;
        }
        if (wasConnected)
        {
            ConnectionStateChanged?.Invoke(this, false);
        }
    }

    public static async Task WriteFrameAsync<T>(Stream stream, T payload, CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, JustDropProtocol.WireJsonOptions);
        if (bytes.Length == 0 || bytes.Length > JustDropProtocol.MaxRpcFrameBytes)
        {
            throw new IOException("RPC frame size exceeds 4 MiB protocol limit.");
        }

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)bytes.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static async Task<T?> ReadFrameAsync<T>(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        if (!await ReadExactAsync(stream, header, ct).ConfigureAwait(false))
        {
            return default;
        }

        var length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length == 0 || length > JustDropProtocol.MaxRpcFrameBytes)
        {
            throw new IOException("Invalid RPC frame length.");
        }

        var payload = new byte[length];
        if (!await ReadExactAsync(stream, payload, ct).ConfigureAwait(false))
        {
            throw new EndOfStreamException("Unexpected EOF while reading RPC frame payload.");
        }

        return JsonSerializer.Deserialize<T>(payload, JustDropProtocol.WireJsonOptions);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read == 0)
            {
                return offset == 0 ? false : throw new EndOfStreamException("Truncated IPC frame.");
            }
            offset += read;
        }
        return true;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        ResetConnection();
        _ioGate.Dispose();
    }
}
