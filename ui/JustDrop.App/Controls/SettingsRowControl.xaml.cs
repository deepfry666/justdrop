// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace JustDrop.App.Controls;

/// <summary>
/// Authentic Windows 11 Settings-style card row:
/// <c>[Fluent Glyph] [Title + Optional Description] ... [Right-Aligned Control]</c>.
/// </summary>
public sealed partial class SettingsRowControl : UserControl
{
    public static readonly DependencyProperty GlyphProperty = DependencyProperty.Register(
        nameof(Glyph),
        typeof(string),
        typeof(SettingsRowControl),
        new PropertyMetadata(string.Empty, OnVisualPropertyChanged));

    public static readonly DependencyProperty TitleProperty = DependencyProperty.Register(
        nameof(Title),
        typeof(string),
        typeof(SettingsRowControl),
        new PropertyMetadata(string.Empty, OnVisualPropertyChanged));

    public static readonly DependencyProperty DescriptionProperty = DependencyProperty.Register(
        nameof(Description),
        typeof(string),
        typeof(SettingsRowControl),
        new PropertyMetadata(string.Empty, OnVisualPropertyChanged));

    public static readonly DependencyProperty DescriptionBrushProperty = DependencyProperty.Register(
        nameof(DescriptionBrush),
        typeof(Brush),
        typeof(SettingsRowControl),
        new PropertyMetadata(null, OnVisualPropertyChanged));

    public static readonly DependencyProperty ActionContentProperty = DependencyProperty.Register(
        nameof(ActionContent),
        typeof(object),
        typeof(SettingsRowControl),
        new PropertyMetadata(null, OnVisualPropertyChanged));

    public string Glyph
    {
        get => (string)GetValue(GlyphProperty);
        set => SetValue(GlyphProperty, value);
    }

    public string Title
    {
        get => (string)GetValue(TitleProperty);
        set => SetValue(TitleProperty, value);
    }

    public string Description
    {
        get => (string)GetValue(DescriptionProperty);
        set => SetValue(DescriptionProperty, value);
    }

    public Brush? DescriptionBrush
    {
        get => (Brush?)GetValue(DescriptionBrushProperty);
        set => SetValue(DescriptionBrushProperty, value);
    }

    public object? ActionContent
    {
        get => GetValue(ActionContentProperty);
        set => SetValue(ActionContentProperty, value);
    }

    public SettingsRowControl()
    {
        InitializeComponent();
        Loaded += (_, _) => SyncParts();
    }

    private static void OnVisualPropertyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is SettingsRowControl row)
        {
            row.SyncParts();
        }
    }

    private void SyncParts()
    {
        GlyphIcon.Glyph = Glyph ?? string.Empty;
        GlyphIcon.Visibility = string.IsNullOrEmpty(Glyph) ? Visibility.Collapsed : Visibility.Visible;

        TitleText.Text = Title ?? string.Empty;

        var hasDesc = !string.IsNullOrWhiteSpace(Description);
        DescriptionText.Text = Description ?? string.Empty;
        DescriptionText.Visibility = hasDesc ? Visibility.Visible : Visibility.Collapsed;
        if (DescriptionBrush is not null)
        {
            DescriptionText.Foreground = DescriptionBrush;
        }

        ActionPresenter.Content = ActionContent;
    }
}
