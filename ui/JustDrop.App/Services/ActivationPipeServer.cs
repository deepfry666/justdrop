// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using JustDrop.App.Models;

namespace JustDrop.App.Services;

/// <summary>
/// Enforces single-instance desktop execution and listens concurrently on
/// <c>\\.\pipe\JustDrop.App.Activation.v1</c> for <see cref="ShellSendRequest"/> JSON frames
/// dispatched by <c>ui/JustDrop.ShellExt</c> (4-byte LE length prefix + UTF-8 JSON, max 4 MiB,
/// max 256 deduplicated paths) as well as cold-start <c>--send-manifest "&lt;temp.json&gt;"</c>.
/// </summary>
public sealed class ActivationPipeServer : IDisposable
{
    private const string SingleInstanceMutexName = @"Local\JustDrop.App.SingleInstance.v1";
    private const int ConcurrentAcceptWorkers = 2;
    private const int MaxServerInstances = 8;

    private Mutex? _instanceMutex;
    private CancellationTokenSource? _cts;
    private Task[]? _listenTasks;
    private bool _disposed;

    public event EventHandler<ShellSendRequest>? SendRequested;
    public event EventHandler? FocusMainWindowRequested;

    /// <summary>
    /// Attempts to claim the single-instance desktop mutex for the current interactive user.
    /// Returns <c>false</c> if another <c>JustDrop.App</c> instance is already running.
    /// </summary>
    public bool TryAcquireSingleInstance()
    {
        _instanceMutex = new Mutex(initiallyOwned: true, name: SingleInstanceMutexName, createdNew: out var createdNew);
        if (!createdNew)
        {
            _instanceMutex.Dispose();
            _instanceMutex = null;
            return false;
        }
        return true;
    }

    public void StartListening()
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        _listenTasks = new Task[ConcurrentAcceptWorkers];
        for (var i = 0; i < ConcurrentAcceptWorkers; i++)
        {
            _listenTasks[i] = Task.Run(() => ListenLoopAsync(_cts.Token));
        }
    }

    /// <summary>
    /// Parses cold-start <c>--send-manifest "&lt;temp.json&gt;"</c> arguments passed by
    /// <c>JustDrop.ShellExt</c> via <c>CreateProcessW</c>. Does NOT delete the manifest file
    /// prematurely — callers MUST call <see cref="TryDeleteTempManifest"/> only after the request
    /// has been accepted locally or confirmed forwarded to the primary instance.
    /// </summary>
    public static ShellSendRequest? TryParseColdStartManifest(string[] args, out string? manifestPath)
    {
        manifestPath = null;
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (!string.Equals(args[i], "--send-manifest", StringComparison.OrdinalIgnoreCase))
                continue;

            var candidatePath = args[i + 1];
            if (string.IsNullOrWhiteSpace(candidatePath) || !File.Exists(candidatePath))
                return null;

            manifestPath = candidatePath;
            try
            {
                var bytes = File.ReadAllBytes(candidatePath);
                if (bytes.Length == 0 || bytes.Length > JustDropProtocol.MaxRpcFrameBytes)
                    return null;

                var request = JsonSerializer.Deserialize<ShellSendRequest>(bytes, JustDropProtocol.WireJsonOptions);
                return SanitizeRequest(request);
            }
            catch
            {
                return null;
            }
        }
        return null;
    }

    /// <summary>
    /// Forwards a <see cref="ShellSendRequest"/> (or an empty focus ping) to the already-running
    /// primary instance over <c>\\.\pipe\JustDrop.App.Activation.v1</c> using the exact 4-byte LE
    /// length-prefixed framing contract, with brief retries while the primary instance starts up.
    /// </summary>
    public static async Task<bool> TryForwardToPrimaryInstanceAsync(
        ShellSendRequest? request,
        CancellationToken ct = default)
    {
        var payload = request ?? new ShellSendRequest
        {
            Version = JustDropProtocol.ActivationProtocolVersion,
            Source = "focus",
            Paths = new List<string>(),
        };

        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                using var client = new NamedPipeClientStream(
                    serverName: ".",
                    pipeName: JustDropProtocol.ActivationPipeName,
                    direction: PipeDirection.Out,
                    options: PipeOptions.Asynchronous,
                    impersonationLevel: TokenImpersonationLevel.Identification);

                await client.ConnectAsync(1200, ct).ConfigureAwait(false);
                await ControlPipeClient.WriteFrameAsync(client, payload, ct).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException)
            {
                return false;
            }
            catch
            {
                if (attempt < 3)
                {
                    try { await Task.Delay(250, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return false; }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Enforces the shared <c>JustDrop.ShellExt</c> validation contract: protocol v1,
    /// non-empty strings without NUL bytes, deduplicated, capped at 256 items.
    /// </summary>
    public static ShellSendRequest? SanitizeRequest(ShellSendRequest? raw)
    {
        if (raw is null || raw.Version != JustDropProtocol.ActivationProtocolVersion)
            return null;

        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cleanPaths = new List<string>();

        foreach (var path in raw.Paths)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Contains('\0'))
                continue;

            var trimmed = path.Trim();
            if (dedup.Add(trimmed))
            {
                cleanPaths.Add(trimmed);
                if (cleanPaths.Count >= JustDropProtocol.MaxShellSendPaths)
                    break;
            }
        }

        return new ShellSendRequest
        {
            Version = raw.Version,
            Source = string.IsNullOrWhiteSpace(raw.Source) ? "explorer" : raw.Source.Trim(),
            Paths = cleanPaths,
        };
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = CreateCurrentUserPipeServer();
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                // Hand off the connected stream to an independent task and immediately return
                // to listening so concurrent Explorer activations never hit ERROR_PIPE_BUSY.
                var accepted = server;
                server = null;
                _ = Task.Run(() => HandleConnectedClientAsync(accepted, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                LogPipeWarning($"Activation pipe listener error: {ex.GetType().Name}: {ex.Message}");
                try
                {
                    await Task.Delay(250, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
            finally
            {
                if (server is not null)
                {
                    try { server.Dispose(); } catch { /* ignore */ }
                }
            }
        }
    }

    private async Task HandleConnectedClientAsync(NamedPipeServerStream server, CancellationToken ct)
    {
        try
        {
            using (server)
            {
                var raw = await ControlPipeClient.ReadFrameAsync<ShellSendRequest>(server, ct).ConfigureAwait(false);
                var sanitized = SanitizeRequest(raw);
                if (sanitized is not null)
                {
                    if (sanitized.Paths.Count > 0)
                    {
                        SendRequested?.Invoke(this, sanitized);
                    }
                    else if (string.Equals(sanitized.Source, "focus", StringComparison.OrdinalIgnoreCase))
                    {
                        FocusMainWindowRequested?.Invoke(this, EventArgs.Empty);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutting down
        }
        catch (Exception ex)
        {
            LogPipeWarning($"Activation pipe client read error: {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Restricts <c>\\.\pipe\JustDrop.App.Activation.v1</c> to the current user SID + local clients only.
    /// Does NOT combine <see cref="PipeOptions.CurrentUserOnly"/> with non-null <see cref="PipeSecurity"/>
    /// (which throws <see cref="ArgumentException"/> in .NET, Issue #12), and omits
    /// <see cref="PipeAccessRights.CreateNewInstance"/> to prevent peer pipe squatting.
    /// </summary>
    private static NamedPipeServerStream CreateCurrentUserPipeServer()
    {
        var security = new PipeSecurity();
        var currentUser = WindowsIdentity.GetCurrent().User;
        if (currentUser is not null)
        {
            security.AddAccessRule(new PipeAccessRule(
                currentUser,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
        }

        return NamedPipeServerStreamAcl.Create(
            pipeName: JustDropProtocol.ActivationPipeName,
            direction: PipeDirection.In,
            maxNumberOfServerInstances: MaxServerInstances,
            transmissionMode: PipeTransmissionMode.Byte,
            options: PipeOptions.Asynchronous,
            inBufferSize: 64 * 1024,
            outBufferSize: 4 * 1024,
            pipeSecurity: security);
    }

    private static void LogPipeWarning(string message)
    {
        Debug.WriteLine(message);
        try
        {
            var logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "JustDrop");
            Directory.CreateDirectory(logDir);
            File.AppendAllText(
                Path.Combine(logDir, "activation-pipe.log"),
                $"[{DateTimeOffset.UtcNow:O}] {message}{Environment.NewLine}");
        }
        catch
        {
            // Non-fatal diagnostic log write failure
        }
    }

    public static void TryDeleteTempManifest(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;

        try
        {
            var fullTemp = Path.GetFullPath(Path.GetTempPath());
            var fullActivationDir = Path.GetFullPath(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "JustDrop",
                "Activation"));
            var fullPath = Path.GetFullPath(path);
            if (fullPath.StartsWith(fullTemp, StringComparison.OrdinalIgnoreCase)
                || fullPath.StartsWith(fullActivationDir, StringComparison.OrdinalIgnoreCase))
            {
                if (File.Exists(fullPath))
                {
                    File.Delete(fullPath);
                }
            }
        }
        catch
        {
            // Non-fatal temp cleanup failure
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        _cts?.Dispose();
        _instanceMutex?.ReleaseMutex();
        _instanceMutex?.Dispose();
    }
}
