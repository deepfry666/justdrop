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
    // All 28 Allowlisted Control Plane v1 RPC Methods
    // ========================================================================

    public Task<RpcCallResult<ServiceStatus>> GetStatusAsync(CancellationToken ct = default) =>
        CallAsync<ServiceStatus>(RpcMethods.GetStatus, null, ct);

    public Task<RpcCallResult<DiagnosticsRpcResult>> RunDiagnosticsAsync(
        bool m1UsbOnly = false,
        string? locale = null,
        CancellationToken ct = default) =>
        CallAsync<DiagnosticsRpcResult>(
            RpcMethods.RunDiagnostics,
            new RunDiagnosticsParams { M1UsbOnly = m1UsbOnly, Locale = locale ?? _localization.CurrentLocale },
            ct);

    public Task<RpcCallResult<ExportedDiagnosticsResult>> ExportRedactedDiagnosticsAsync(
        string? outputDir = null,
        string? locale = null,
        CancellationToken ct = default) =>
        CallAsync<ExportedDiagnosticsResult>(
            RpcMethods.ExportRedactedDiagnostics,
            new ExportRedactedDiagnosticsParams { Locale = locale ?? _localization.CurrentLocale, OutputDir = outputDir },
            ct);

    public Task<RpcCallResult<VisibilityStatusResult>> SetVisibilityAsync(
        ServiceVisibilityMode mode,
        ulong? durationSecs = null,
        CancellationToken ct = default) =>
        CallAsync<VisibilityStatusResult>(
            RpcMethods.SetVisibility,
            new SetVisibilityParams { Mode = mode, DurationSecs = durationSecs },
            ct);

    public Task<RpcCallResult<ServiceStatus>> EnableAirDropAsync(
        bool allowPcieTakeover = false,
        bool allowExperimentalTier3 = false,
        CancellationToken ct = default) =>
        CallAsync<ServiceStatus>(
            RpcMethods.EnableAirDrop,
            new EnableAirDropParams
            {
                AllowPcieTakeover = allowPcieTakeover,
                AllowExperimentalTier3 = allowExperimentalTier3,
            },
            ct);

    public Task<RpcCallResult<ServiceStatus>> DisableAirDropAsync(CancellationToken ct = default) =>
        CallAsync<ServiceStatus>(RpcMethods.DisableAirDrop, null, ct);

    public Task<RpcCallResult<List<PeerInfo>>> ListPeersAsync(CancellationToken ct = default) =>
        CallAsync<List<PeerInfo>>(RpcMethods.ListPeers, null, ct);

    public Task<RpcCallResult<List<PendingOfferSummary>>> ListPendingTransfersAsync(CancellationToken ct = default) =>
        CallAsync<List<PendingOfferSummary>>(RpcMethods.ListPendingTransfers, null, ct);

    public Task<RpcCallResult<WaitEventsResult>> WaitEventsAsync(
        ulong sinceSeq,
        ulong? timeoutMs = 10_000,
        CancellationToken ct = default) =>
        CallAsync<WaitEventsResult>(
            RpcMethods.WaitEvents,
            new WaitEventsParams { SinceSeq = sinceSeq, TimeoutMs = timeoutMs },
            ct);

    public Task<RpcCallResult<SetReceiveDirectoryResult>> SetReceiveDirectoryAsync(
        string path,
        CancellationToken ct = default) =>
        CallAsync<SetReceiveDirectoryResult>(
            RpcMethods.SetReceiveDirectory,
            new SetReceiveDirectoryParams { Path = path },
            ct);

    public Task<RpcCallResult<TransferActionResult>> AcceptTransferAsync(
        ulong transferId,
        CancellationToken ct = default) =>
        CallAsync<TransferActionResult>(
            RpcMethods.AcceptTransfer,
            new TransferIdParams { TransferId = transferId },
            ct);

    public Task<RpcCallResult<TransferActionResult>> DeclineTransferAsync(
        ulong transferId,
        CancellationToken ct = default) =>
        CallAsync<TransferActionResult>(
            RpcMethods.DeclineTransfer,
            new TransferIdParams { TransferId = transferId },
            ct);

    public Task<RpcCallResult<TransferActionResult>> CancelTransferAsync(
        ulong transferId,
        CancellationToken ct = default) =>
        CallAsync<TransferActionResult>(
            RpcMethods.CancelTransfer,
            new TransferIdParams { TransferId = transferId },
            ct);

    public Task<RpcCallResult<SendFilesResult>> SendFilesAsync(
        string target,
        IReadOnlyList<string> paths,
        CancellationToken ct = default) =>
        CallAsync<SendFilesResult>(
            RpcMethods.SendFiles,
            new SendFilesParams { Target = target, Paths = new List<string>(paths) },
            ct);

    public Task<RpcCallResult<SendFilesResult>> SendUrlsAsync(
        string target,
        IReadOnlyList<string> urls,
        CancellationToken ct = default) =>
        CallAsync<SendFilesResult>(
            RpcMethods.SendUrls,
            new SendUrlsParams { Target = target, Urls = new List<string>(urls) },
            ct);

    public Task<RpcCallResult<SetDeviceNameResult>> SetDeviceNameAsync(
        string deviceName,
        CancellationToken ct = default) =>
        CallAsync<SetDeviceNameResult>(
            RpcMethods.SetDeviceName,
            new SetDeviceNameParams { DeviceName = deviceName },
            ct);

    public Task<RpcCallResult<AutoReleasePolicyResult>> SetAutoReleasePolicyAsync(
        bool enabled,
        ulong idleSecs,
        CancellationToken ct = default) =>
        CallAsync<AutoReleasePolicyResult>(
            RpcMethods.SetAutoReleasePolicy,
            new SetAutoReleasePolicyParams { Enabled = enabled, IdleSecs = idleSecs },
            ct);

    public Task<RpcCallResult<RestoreReport>> RestoreWifiAsync(CancellationToken ct = default) =>
        CallAsync<RestoreReport>(RpcMethods.RestoreWifi, null, ct);

    public Task<RpcCallResult<ShutdownResult>> ShutdownAsync(CancellationToken ct = default) =>
        CallAsync<ShutdownResult>(RpcMethods.Shutdown, null, ct);

    public Task<RpcCallResult<IdentityStatusDto>> GetIdentityStatusAsync(CancellationToken ct = default) =>
        CallAsync<IdentityStatusDto>(RpcMethods.GetIdentityStatus, null, ct);

    public Task<RpcCallResult<IdentityStatusDto>> SignInIdentityAsync(
        SignInIdentityParams parameters,
        CancellationToken ct = default) =>
        CallAsync<IdentityStatusDto>(RpcMethods.SignInIdentity, parameters, ct);

    public Task<RpcCallResult<SignOutIdentityResult>> SignOutIdentityAsync(CancellationToken ct = default) =>
        CallAsync<SignOutIdentityResult>(RpcMethods.SignOutIdentity, null, ct);

    public Task<RpcCallResult<IdentityContactsResult>> ListContactsAsync(CancellationToken ct = default) =>
        CallAsync<IdentityContactsResult>(RpcMethods.ListContacts, null, ct);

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
            ct);

    public Task<RpcCallResult<SetAutoAcceptOwnDevicesResult>> SetAutoAcceptOwnDevicesAsync(
        bool enabled,
        CancellationToken ct = default) =>
        CallAsync<SetAutoAcceptOwnDevicesResult>(
            RpcMethods.SetAutoAcceptOwnDevices,
            new SetAutoAcceptOwnDevicesParams { Enabled = enabled },
            ct);

    public Task<RpcCallResult<RemoveContactResult>> RemoveContactAsync(
        string hashHex,
        CancellationToken ct = default) =>
        CallAsync<RemoveContactResult>(
            RpcMethods.RemoveContact,
            new RemoveContactParams { HashHex = hashHex },
            ct);

    public Task<RpcCallResult<OwnDeviceDto>> RegisterOwnDeviceAsync(
        string deviceName,
        string certPem,
        CancellationToken ct = default) =>
        CallAsync<OwnDeviceDto>(
            RpcMethods.RegisterOwnDevice,
            new RegisterOwnDeviceParams { DeviceName = deviceName, CertPem = certPem },
            ct);

    public Task<RpcCallResult<RemoveOwnDeviceResult>> RemoveOwnDeviceAsync(
        string certFingerprintSha256,
        CancellationToken ct = default) =>
        CallAsync<RemoveOwnDeviceResult>(
            RpcMethods.RemoveOwnDevice,
            new RemoveOwnDeviceParams { CertFingerprintSha256 = certFingerprintSha256 },
            ct);

    // ========================================================================
    // Core Framed Request / Response Transport
    // ========================================================================

    private async Task<RpcCallResult<T>> CallAsync<T>(string method, object? parameters, CancellationToken ct)
    {
        if (_disposed)
        {
            return RpcCallResult<T>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.ServiceOffline,
                    "ErrorOfflineWhat",
                    "ErrorOfflineWhy",
                    "ErrorOfflineFix"));
        }

        await _ioGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var pipe = await EnsureConnectedAsync(ct).ConfigureAwait(false);
            var id = (ulong)Interlocked.Increment(ref _nextRequestId);

            JsonElement? paramElement = parameters is null
                ? null
                : JsonSerializer.SerializeToElement(parameters, JustDropProtocol.WireJsonOptions);

            var request = new ControlRpcRequest
            {
                Version = JustDropProtocol.ControlRpcVersion,
                Id = id,
                Method = method,
                Params = paramElement,
            };

            await WriteFrameAsync(pipe, request, ct).ConfigureAwait(false);
            var response = await ReadFrameAsync<ControlRpcResponse>(pipe, ct).ConfigureAwait(false);

            if (response is null || response.Version != JustDropProtocol.ControlRpcVersion || response.Id != id)
            {
                ResetConnection();
                return RpcCallResult<T>.Fail(
                    _localization.CreateThreePartError(
                        ServiceErrorCode.IpcError,
                        "ErrorInvalidResponseWhat",
                        "ErrorInvalidResponseWhy",
                        "ErrorInvalidResponseFix"));
            }

            if (!response.Ok)
            {
                if (response.Error is not null)
                {
                    return RpcCallResult<T>.Fail(_localization.FromRpcError(response.Error));
                }

                return RpcCallResult<T>.Fail(
                    _localization.CreateThreePartError(
                        ServiceErrorCode.IpcError,
                        "ErrorInvalidResponseWhat",
                        "ErrorInvalidResponseWhy",
                        "ErrorInvalidResponseFix"));
            }

            if (response.Result is null)
            {
                return RpcCallResult<T>.Fail(
                    _localization.CreateThreePartError(
                        ServiceErrorCode.IpcError,
                        "ErrorInvalidResponseWhat",
                        "ErrorInvalidResponseWhy",
                        "ErrorInvalidResponseFix"));
            }

            var value = response.Result.Value.Deserialize<T>(JustDropProtocol.WireJsonOptions);
            if (value is null)
            {
                return RpcCallResult<T>.Fail(
                    _localization.CreateThreePartError(
                        ServiceErrorCode.IpcError,
                        "ErrorInvalidResponseWhat",
                        "ErrorInvalidResponseWhy",
                        "ErrorInvalidResponseFix"));
            }

            return RpcCallResult<T>.Ok(value);
        }
        catch (UnauthorizedAccessException)
        {
            ResetConnection();
            return RpcCallResult<T>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.SddlPolicyViolation,
                    "ErrorPermissionDeniedWhat",
                    "ErrorPermissionDeniedWhy",
                    "ErrorPermissionDeniedFix"));
        }
        catch (TimeoutException)
        {
            ResetConnection();
            return RpcCallResult<T>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.ServiceOffline,
                    "ErrorOfflineWhat",
                    "ErrorOfflineWhy",
                    "ErrorOfflineFix"));
        }
        catch (IOException)
        {
            ResetConnection();
            return RpcCallResult<T>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.IpcError,
                    "ErrorPipeBrokenWhat",
                    "ErrorPipeBrokenWhy",
                    "ErrorPipeBrokenFix"));
        }
        catch (JsonException)
        {
            ResetConnection();
            return RpcCallResult<T>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.IpcError,
                    "ErrorInvalidResponseWhat",
                    "ErrorInvalidResponseWhy",
                    "ErrorInvalidResponseFix"));
        }
        finally
        {
            _ioGate.Release();
        }
    }

    private async Task<NamedPipeClientStream> EnsureConnectedAsync(CancellationToken ct)
    {
        if (_pipe is { IsConnected: true })
        {
            return _pipe;
        }

        ResetConnection();
        // SECURITY_IMPERSONATION matches crates/justdrop-service/src/ipc.rs WindowsNamedPipeClient
        // so LocalSystem can verify caller SID and per-user file ACLs (Issues #1, #15, #19).
        var client = new NamedPipeClientStream(
            serverName: ".",
            pipeName: JustDropProtocol.ControlPipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous,
            impersonationLevel: TokenImpersonationLevel.Impersonation);

        try
        {
            await client.ConnectAsync(1500, ct).ConfigureAwait(false);
            // Issue #1/#8: Verify the pipe server is owned by NT AUTHORITY\SYSTEM (S-1-5-18) or
            // BUILTIN\Administrators (S-1-5-32-544) BEFORE sending any RPC frames, blocking
            // cross-user pipe-squatting impersonation attacks when JustDropService is stopped/restarting.
            VerifyPipeServerOwnerIsPrivileged(client);
            _pipe = client;
            ConnectionStateChanged?.Invoke(this, true);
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
