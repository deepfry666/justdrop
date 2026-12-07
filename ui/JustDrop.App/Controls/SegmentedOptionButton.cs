// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;

namespace JustDrop.App.Controls;

/// <summary>
/// A segmented-control option button that exposes UI Automation
/// <see cref="ISelectionItemProvider"/> selection state to Narrator and other assistive technologies.
/// </summary>
public sealed class SegmentedOptionButton : Button
{
    public static readonly DependencyProperty IsSelectedProperty = DependencyProperty.Register(
        nameof(IsSelected),
        typeof(bool),
        typeof(SegmentedOptionButton),
        new PropertyMetadata(false, OnIsSelectedChanged));

    public event EventHandler? SelectionInvoked;

    public bool IsSelected
    {
        get => (bool)GetValue(IsSelectedProperty);
        set => SetValue(IsSelectedProperty, value);
    }

    public SegmentedOptionButton()
    {
        DefaultStyleKey = typeof(Button);
    }

    internal void InvokeSelection() => SelectionInvoked?.Invoke(this, EventArgs.Empty);

    protected override AutomationPeer OnCreateAutomationPeer() =>
        new SegmentedOptionButtonAutomationPeer(this);

    private static void OnIsSelectedChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is SegmentedOptionButton button
            && FrameworkElementAutomationPeer.FromElement(button) is SegmentedOptionButtonAutomationPeer peer)
        {
            peer.NotifySelectionChanged((bool)e.OldValue, (bool)e.NewValue);
        }
    }
}

public sealed class SegmentedOptionButtonAutomationPeer : ButtonAutomationPeer, ISelectionItemProvider
{
    public SegmentedOptionButtonAutomationPeer(SegmentedOptionButton owner)
        : base(owner)
    {
    }

    protected override object GetPatternCore(PatternInterface patternInterface)
    {
        if (patternInterface == PatternInterface.SelectionItem)
        {
            return this;
        }
        return base.GetPatternCore(patternInterface);
    }

    public bool IsSelected => ((SegmentedOptionButton)Owner).IsSelected;

    public IRawElementProviderSimple SelectionContainer => null!;

    public void AddToSelection() => Select();

    public void RemoveFromSelection()
    {
        // Segmented visibility is mutually exclusive; deselect by choosing another segment.
    }

    public void Select() => ((SegmentedOptionButton)Owner).InvokeSelection();

    internal void NotifySelectionChanged(bool oldValue, bool newValue)
    {
        RaisePropertyChangedEvent(SelectionItemPatternIdentifiers.IsSelectedProperty, oldValue, newValue);
        if (newValue)
        {
            RaiseAutomationEvent(AutomationEvents.SelectionItemPatternOnElementSelected);
        }
    }
}
