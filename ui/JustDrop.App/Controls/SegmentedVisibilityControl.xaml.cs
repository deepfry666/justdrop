// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace JustDrop.App.Controls;

/// <summary>
/// Native Fluent 2 / Apple-inspired 3-way segmented control with a GPU-accelerated
/// Composition spring sliding selection pill (<c>Off</c> | <c>ContactsOnly</c> | <c>Everyone</c>).
/// </summary>
public sealed partial class SegmentedVisibilityControl : UserControl
{
    public static readonly DependencyProperty SelectedIndexProperty = DependencyProperty.Register(
        nameof(SelectedIndex),
        typeof(int),
        typeof(SegmentedVisibilityControl),
        new PropertyMetadata(0, OnSelectionPropertyChanged));

    public static readonly DependencyProperty OffLabelProperty = DependencyProperty.Register(
        nameof(OffLabel),
        typeof(string),
        typeof(SegmentedVisibilityControl),
        new PropertyMetadata("Off", OnLabelPropertyChanged));

    public static readonly DependencyProperty ContactsLabelProperty = DependencyProperty.Register(
        nameof(ContactsLabel),
        typeof(string),
        typeof(SegmentedVisibilityControl),
        new PropertyMetadata("Contacts Only", OnLabelPropertyChanged));

    public static readonly DependencyProperty EveryoneLabelProperty = DependencyProperty.Register(
        nameof(EveryoneLabel),
        typeof(string),
        typeof(SegmentedVisibilityControl),
        new PropertyMetadata("Everyone (10m)", OnLabelPropertyChanged));

    public static readonly DependencyProperty AnimationsEnabledProperty = DependencyProperty.Register(
        nameof(AnimationsEnabled),
        typeof(bool),
        typeof(SegmentedVisibilityControl),
        new PropertyMetadata(true));

    private bool _hasInitializedPill;

    public event EventHandler<string>? SelectionRequested;

    public int SelectedIndex
    {
        get => (int)GetValue(SelectedIndexProperty);
        set => SetValue(SelectedIndexProperty, value);
    }

    public string OffLabel
    {
        get => (string)GetValue(OffLabelProperty);
        set => SetValue(OffLabelProperty, value);
    }

    public string ContactsLabel
    {
        get => (string)GetValue(ContactsLabelProperty);
        set => SetValue(ContactsLabelProperty, value);
    }

    public string EveryoneLabel
    {
        get => (string)GetValue(EveryoneLabelProperty);
        set => SetValue(EveryoneLabelProperty, value);
    }

    public bool AnimationsEnabled
    {
        get => (bool)GetValue(AnimationsEnabledProperty);
        set => SetValue(AnimationsEnabledProperty, value);
    }

    public SegmentedVisibilityControl()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            ApplyLabels();
            UpdateVisualState(immediate: true);
        };
    }

    private static void OnSelectionPropertyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is SegmentedVisibilityControl ctrl)
        {
            ctrl.UpdateVisualState(immediate: !ctrl._hasInitializedPill);
        }
    }

    private static void OnLabelPropertyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is SegmentedVisibilityControl ctrl)
        {
            ctrl.ApplyLabels();
        }
    }

    private void ApplyLabels()
    {
        BtnOff.Content = OffLabel;
        BtnContacts.Content = ContactsLabel;
        BtnEveryone.Content = EveryoneLabel;
    }

    private void OnTrackSizeChanged(object sender, SizeChangedEventArgs e)
    {
        UpdateVisualState(immediate: true);
    }

    private void UpdateVisualState(bool immediate)
    {
        var idx = Math.Clamp(SelectedIndex, 0, 2);

        UpdateButtonEmphasis(BtnOff, idx == 0);
        UpdateButtonEmphasis(BtnContacts, idx == 1);
        UpdateButtonEmphasis(BtnEveryone, idx == 2);

        var totalWidth = SegmentsGrid.ActualWidth;
        if (totalWidth <= 1.0)
            return;

        // Column widths match Grid.ColumnDefinitions: 1 : 1 : 1.18 (sum = 3.18)
        const double totalWeight = 3.18;
        var w0 = totalWidth * (1.0 / totalWeight);
        var w1 = totalWidth * (1.0 / totalWeight);
        var w2 = totalWidth - w0 - w1;

        var (targetX, targetWidth) = idx switch
        {
            1 => (w0, w1),
            2 => (w0 + w1, w2),
            _ => (0.0, w0),
        };

        ActivePill.Width = Math.Max(0.0, targetWidth);
        FluentMotion.AnimateHorizontalSpring(ActivePill, (float)targetX, AnimationsEnabled, immediate);
        _hasInitializedPill = true;
    }

    private static void UpdateButtonEmphasis(Button button, bool isSelected)
    {
        button.FontWeight = isSelected ? FontWeights.SemiBold : FontWeights.Normal;
        button.Opacity = isSelected ? 1.0 : 0.72;
    }

    private void OnOffClicked(object sender, RoutedEventArgs e)
    {
        SelectedIndex = 0;
        SelectionRequested?.Invoke(this, "Off");
    }

    private void OnContactsClicked(object sender, RoutedEventArgs e)
    {
        SelectedIndex = 1;
        SelectionRequested?.Invoke(this, "ContactsOnly");
    }

    private void OnEveryoneClicked(object sender, RoutedEventArgs e)
    {
        SelectedIndex = 2;
        SelectionRequested?.Invoke(this, "Everyone");
    }
}
