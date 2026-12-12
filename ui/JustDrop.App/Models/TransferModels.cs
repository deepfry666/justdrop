// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Serialization;

namespace JustDrop.App.Models;

public enum AppleDeviceKind
{
    IPhone,
    IPad,
    Mac,
}

public enum TransferDirection
{
    Incoming,
    Outgoing,
}

public enum TransferCardStage
{
    IncomingOffer,
    InProgress,
    Completed,
    Failed,
}

public enum TrayVisualState
{
    Stopped,
    Ready,
    ActiveTransfer,
}

/// <summary>
/// Live transfer state displayed in the ephemeral screen-edge <c>TransferCardWindow</c>
/// and reflected in the system tray tooltip.
/// </summary>
public sealed class ActiveTransferState
{
    public ulong TransferId { get; set; }
    public TransferDirection Direction { get; set; }
    public TransferCardStage Stage { get; set; }
    public string PeerName { get; set; } = string.Empty;
    public string PeerModel { get; set; } = string.Empty;
    public AppleDeviceKind DeviceKind { get; set; } = AppleDeviceKind.IPhone;
    public List<string> FileNames { get; set; } = new();
    public List<string> CommittedPaths { get; set; } = new();
    public List<string> Urls { get; set; } = new();
    public string? ThumbnailPath { get; set; }
    public string? ThumbnailBase64 { get; set; }
    public ulong BytesTransferred { get; set; }
    public ulong TotalBytes { get; set; }
    public double BytesPerSecond { get; set; }
    public TimeSpan? EstimatedRemaining { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastUpdatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string? FailureReason { get; set; }
    public bool HasServerTransferId { get; set; } = true;
    public bool CancelRequestedBeforeAssigned { get; set; }
    public bool HistoryRecorded { get; set; }

    public bool IsUrlTransfer => Urls.Count > 0;
    public string? PrimaryUrl => Urls.FirstOrDefault();
    public bool IsAwaitingTransferStart =>
        Stage == TransferCardStage.InProgress && BytesTransferred == 0 && BytesPerSecond <= 0;

    public double ProgressPercent =>
        TotalBytes == 0 ? 0.0 : Math.Clamp((double)BytesTransferred / TotalBytes * 100.0, 0.0, 100.0);

    public bool HasImageAttachment =>
        CommittedPaths.Any(IsImageFilePath) || FileNames.Any(IsImageFilePath);

    public string? FirstImagePath =>
        CommittedPaths.FirstOrDefault(IsImageFilePath);

    public static bool IsImageFilePath(string path)
    {
        var ext = Path.GetExtension(path);
        return ext.Equals(".jpg", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".jpeg", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".png", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".heic", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".webp", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".bmp", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".gif", StringComparison.OrdinalIgnoreCase);
    }

    public static AppleDeviceKind ClassifyDeviceModel(string? modelName, string? computerName = null)
    {
        if (ContainsIgnoreCase(modelName, "iPad") || ContainsIgnoreCase(computerName, "iPad"))
            return AppleDeviceKind.IPad;
        if (ContainsIgnoreCase(modelName, "Mac") || ContainsIgnoreCase(computerName, "Mac"))
            return AppleDeviceKind.Mac;
        return AppleDeviceKind.IPhone;
    }

    private static bool ContainsIgnoreCase(string? value, string needle) =>
        value is not null && value.Contains(needle, StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// Persisted transfer history entry stored in <c>%LocalAppData%\JustDrop\history.json</c>
/// (capped at 100 entries) and rendered in <c>OverviewPage</c>.
/// </summary>
public sealed class TransferHistoryItem
{
    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("direction")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public TransferDirection Direction { get; set; }

    [JsonPropertyName("peer_name")]
    public string PeerName { get; set; } = string.Empty;

    [JsonPropertyName("device_kind")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public AppleDeviceKind DeviceKind { get; set; } = AppleDeviceKind.IPhone;

    [JsonPropertyName("summary")]
    public string Summary { get; set; } = string.Empty;

    [JsonPropertyName("total_bytes")]
    public ulong TotalBytes { get; set; }

    [JsonPropertyName("succeeded")]
    public bool Succeeded { get; set; }

    [JsonPropertyName("failure_reason")]
    public string? FailureReason { get; set; }

    [JsonPropertyName("primary_path")]
    public string? PrimaryPath { get; set; }

    [JsonPropertyName("primary_url")]
    public string? PrimaryUrl { get; set; }

    [JsonPropertyName("completed_at")]
    public DateTimeOffset CompletedAt { get; set; } = DateTimeOffset.Now;

    [JsonIgnore]
    public bool IsUrlItem => !string.IsNullOrWhiteSpace(PrimaryUrl);

    [JsonIgnore]
    public bool IsFailed => !Succeeded;

    [JsonIgnore]
    public bool HasFailureDetail => !Succeeded && !string.IsNullOrWhiteSpace(FailureReason);

    [JsonIgnore]
    public string FailureDisplayText => string.IsNullOrWhiteSpace(FailureReason)
        ? Services.LocalizationService.GetCurrentOrFallback("TransferFailedTitle", "Transfer failed")
        : FailureReason;

    [JsonIgnore]
    public string CompletedAtDisplay
    {
        get
        {
            var local = CompletedAt.ToLocalTime();
            return local.Date == DateTimeOffset.Now.Date
                ? local.ToString("HH:mm")
                : local.ToString("MM-dd HH:mm");
        }
    }

    [JsonIgnore]
    public string DirectionGlyph => Direction == TransferDirection.Incoming ? "\uE896" : "\uE898";

    [JsonIgnore]
    public string DeviceFontGlyph => IsUrlItem
        ? "\uE71B"
        : DeviceKind switch
        {
            AppleDeviceKind.IPad => "\uE70A",
            AppleDeviceKind.Mac => "\uE7F8",
            _ => "\uE8EA",
        };
}

/// <summary>
/// Three-part bilingual user error message ("What happened + Why + How to fix").
/// </summary>
public sealed class UserFriendlyError
{
    public ServiceErrorCode Code { get; init; }
    public string TechnicalMessage { get; init; } = string.Empty;
    public string WhatHappened { get; init; } = string.Empty;
    public string Why { get; init; } = string.Empty;
    public string HowToFix { get; init; } = string.Empty;
    public RpcError? SourceRpcError { get; init; }
    public string? WhatKey { get; init; }
    public string? WhyKey { get; init; }
    public string? FixKey { get; init; }
}
