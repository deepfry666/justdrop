// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;

namespace JustDrop.App.Controls;

/// <summary>
/// A <see cref="ComboBox"/> that requires the dropdown popup to be explicitly opened before
/// accepting mouse-wheel interaction. While closed, wheel events are ignored (preventing
/// accidental selection changes) and left unhandled so enclosing <see cref="ScrollViewer"/>
/// containers scroll smoothly.
/// </summary>
public sealed class NoWheelComboBox : ComboBox
{
    public NoWheelComboBox()
    {
        DefaultStyleKey = typeof(ComboBox);
    }

    protected override void OnPointerWheelChanged(PointerRoutedEventArgs e)
    {
        if (IsDropDownOpen)
        {
            base.OnPointerWheelChanged(e);
        }
    }
}
