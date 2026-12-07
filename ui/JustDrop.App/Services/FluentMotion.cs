// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Numerics;
using System.Threading.Tasks;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;

namespace JustDrop.App.Services;

/// <summary>
/// GPU-accelerated Windows 11 Fluent 2 motion engine powered by <see cref="Microsoft.UI.Composition"/>.
/// Every animation uses official Fluent 2 bezier curves or natural spring physics, runs off the
/// UI thread at 60/120fps, and degrades instantaneously when Windows
/// <c>UISettings.AnimationsEnabled</c> is disabled (<c>docs/UI_DESIGN.md</c> §4).
/// </summary>
public static class FluentMotion
{
    private const string CenterPointExpr = "Vector3(this.Target.Size.X * 0.5f, this.Target.Size.Y * 0.5f, 0.0f)";

    private static CubicBezierEasingFunction CreateDecelerateEasing(Compositor c) =>
        c.CreateCubicBezierEasingFunction(new Vector2(0.0f, 0.0f), new Vector2(0.0f, 1.0f));

    private static CubicBezierEasingFunction CreateAccelerateEasing(Compositor c) =>
        c.CreateCubicBezierEasingFunction(new Vector2(1.0f, 0.0f), new Vector2(1.0f, 1.0f));

    private static CubicBezierEasingFunction CreatePointToPointEasing(Compositor c) =>
        c.CreateCubicBezierEasingFunction(new Vector2(0.55f, 0.55f), new Vector2(0.0f, 1.0f));

    /// <summary>
    /// Ensures a <see cref="Visual"/> scales symmetrically around its dynamic layout center.
    /// </summary>
    public static Visual PrepareAnimatedVisual(UIElement element, bool enableTranslation = true)
    {
        if (enableTranslation)
        {
            ElementCompositionPreview.SetIsTranslationEnabled(element, true);
        }

        var visual = ElementCompositionPreview.GetElementVisual(element);
        var center = visual.Compositor.CreateExpressionAnimation(CenterPointExpr);
        visual.StartAnimation("CenterPoint", center);
        return visual;
    }

    /// <summary>
    /// Plays a crisp Fluent 2 overlay entrance (soft upward glide + gentle scale-in + fade)
    /// for <c>QuickFlyoutWindow</c>, <c>TransferCardWindow</c>, and <c>SendRadarWindow</c>.
    /// </summary>
    public static void AnimateOverlayEnter(
        UIElement element,
        bool animationsEnabled,
        float slideY = 14f,
        float startScale = 0.965f,
        int durationMs = 230)
    {
        var visual = PrepareAnimatedVisual(element);
        if (!animationsEnabled)
        {
            visual.Opacity = 1.0f;
            visual.Scale = Vector3.One;
            visual.Properties.InsertVector3("Translation", Vector3.Zero);
            return;
        }

        var c = visual.Compositor;
        var ease = CreateDecelerateEasing(c);
        var duration = TimeSpan.FromMilliseconds(durationMs);

        var opacityAnim = c.CreateScalarKeyFrameAnimation();
        opacityAnim.InsertKeyFrame(0.0f, 0.0f);
        opacityAnim.InsertKeyFrame(1.0f, 1.0f, ease);
        opacityAnim.Duration = TimeSpan.FromMilliseconds(Math.Max(140, durationMs - 40));

        var translateAnim = c.CreateVector3KeyFrameAnimation();
        translateAnim.InsertKeyFrame(0.0f, new Vector3(0f, slideY, 0f));
        translateAnim.InsertKeyFrame(1.0f, Vector3.Zero, ease);
        translateAnim.Duration = duration;

        var scaleAnim = c.CreateVector3KeyFrameAnimation();
        scaleAnim.InsertKeyFrame(0.0f, new Vector3(startScale, startScale, 1.0f));
        scaleAnim.InsertKeyFrame(1.0f, Vector3.One, ease);
        scaleAnim.Duration = duration;

        visual.StartAnimation(nameof(Visual.Opacity), opacityAnim);
        visual.StartAnimation("Translation", translateAnim);
        visual.StartAnimation(nameof(Visual.Scale), scaleAnim);
    }

    /// <summary>
    /// Plays a graceful Fluent 2 exit animation (accelerate fade + subtle slide) and awaits
    /// completion before closing the overlay window.
    /// </summary>
    public static async Task AnimateOverlayExitAsync(
        UIElement element,
        bool animationsEnabled,
        float slideY = 10f,
        int durationMs = 150)
    {
        if (!animationsEnabled)
            return;

        try
        {
            var visual = PrepareAnimatedVisual(element);
            var c = visual.Compositor;
            var ease = CreateAccelerateEasing(c);
            var duration = TimeSpan.FromMilliseconds(durationMs);

            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var batch = c.CreateScopedBatch(CompositionBatchTypes.Animation);
            batch.Completed += (_, _) => tcs.TrySetResult(true);

            var opacityAnim = c.CreateScalarKeyFrameAnimation();
            opacityAnim.InsertKeyFrame(1.0f, 0.0f, ease);
            opacityAnim.Duration = duration;

            var translateAnim = c.CreateVector3KeyFrameAnimation();
            translateAnim.InsertKeyFrame(1.0f, new Vector3(0f, slideY, 0f), ease);
            translateAnim.Duration = duration;

            var scaleAnim = c.CreateVector3KeyFrameAnimation();
            scaleAnim.InsertKeyFrame(1.0f, new Vector3(0.975f, 0.975f, 1.0f), ease);
            scaleAnim.Duration = duration;

            visual.StartAnimation(nameof(Visual.Opacity), opacityAnim);
            visual.StartAnimation("Translation", translateAnim);
            visual.StartAnimation(nameof(Visual.Scale), scaleAnim);
            batch.End();

            // Safety timeout guarantees window closure can never hang
            await Task.WhenAny(tcs.Task, Task.Delay(durationMs + 80));
        }
        catch
        {
            // Non-fatal if visual tree is already tearing down
        }
    }

    /// <summary>
    /// Animates top-level sections inside a page with a restrained Windows 11 staggered entrance.
    /// </summary>
    public static void AnimatePageEntrance(Panel container, bool animationsEnabled)
    {
        var count = Math.Min(container.Children.Count, 7);
        for (var i = 0; i < count; i++)
        {
            var child = container.Children[i];
            if (child.Visibility == Visibility.Collapsed)
                continue;

            var visual = PrepareAnimatedVisual(child);
            if (!animationsEnabled)
            {
                visual.Opacity = 1.0f;
                visual.Properties.InsertVector3("Translation", Vector3.Zero);
                continue;
            }

            var c = visual.Compositor;
            var ease = CreateDecelerateEasing(c);
            var delay = TimeSpan.FromMilliseconds(i * 28);
            var duration = TimeSpan.FromMilliseconds(240);

            visual.Opacity = 0.0f;
            visual.Properties.InsertVector3("Translation", new Vector3(0f, 12f, 0f));

            var opacityAnim = c.CreateScalarKeyFrameAnimation();
            opacityAnim.InsertKeyFrame(0.0f, 0.0f);
            opacityAnim.InsertKeyFrame(1.0f, 1.0f, ease);
            opacityAnim.DelayTime = delay;
            opacityAnim.DelayBehavior = AnimationDelayBehavior.SetInitialValueBeforeDelay;
            opacityAnim.Duration = TimeSpan.FromMilliseconds(190);

            var translateAnim = c.CreateVector3KeyFrameAnimation();
            translateAnim.InsertKeyFrame(0.0f, new Vector3(0f, 12f, 0f));
            translateAnim.InsertKeyFrame(1.0f, Vector3.Zero, ease);
            translateAnim.DelayTime = delay;
            translateAnim.DelayBehavior = AnimationDelayBehavior.SetInitialValueBeforeDelay;
            translateAnim.Duration = duration;

            visual.StartAnimation(nameof(Visual.Opacity), opacityAnim);
            visual.StartAnimation("Translation", translateAnim);
        }
    }

    /// <summary>
    /// Smoothly crossfades and micro-slides a stage container (e.g., TransferCard Stage 1 → 2 → 3).
    /// </summary>
    public static void AnimateStageCrossfade(UIElement element, bool animationsEnabled, float slideY = 8f)
    {
        var visual = PrepareAnimatedVisual(element);
        if (!animationsEnabled)
        {
            visual.Opacity = 1.0f;
            visual.Properties.InsertVector3("Translation", Vector3.Zero);
            return;
        }

        var c = visual.Compositor;
        var ease = CreateDecelerateEasing(c);

        var opacityAnim = c.CreateScalarKeyFrameAnimation();
        opacityAnim.InsertKeyFrame(0.0f, 0.0f);
        opacityAnim.InsertKeyFrame(1.0f, 1.0f, ease);
        opacityAnim.Duration = TimeSpan.FromMilliseconds(180);

        var translateAnim = c.CreateVector3KeyFrameAnimation();
        translateAnim.InsertKeyFrame(0.0f, new Vector3(0f, slideY, 0f));
        translateAnim.InsertKeyFrame(1.0f, Vector3.Zero, ease);
        translateAnim.Duration = TimeSpan.FromMilliseconds(210);

        visual.StartAnimation(nameof(Visual.Opacity), opacityAnim);
        visual.StartAnimation("Translation", translateAnim);
    }

    /// <summary>
    /// Tactile natural spring pop for completion checkmarks and confirmation badges.
    /// </summary>
    public static void AnimateSpringPop(UIElement element, bool animationsEnabled, float startScale = 0.62f)
    {
        var visual = PrepareAnimatedVisual(element, enableTranslation: false);
        if (!animationsEnabled)
        {
            visual.Scale = Vector3.One;
            visual.Opacity = 1.0f;
            return;
        }

        var c = visual.Compositor;
        var spring = c.CreateSpringVector3Animation();
        spring.InitialValue = new Vector3(startScale, startScale, 1.0f);
        spring.FinalValue = Vector3.One;
        spring.DampingRatio = 0.62f;
        spring.Period = TimeSpan.FromMilliseconds(54);

        var fade = c.CreateScalarKeyFrameAnimation();
        fade.InsertKeyFrame(0.0f, 0.0f);
        fade.InsertKeyFrame(1.0f, 1.0f, CreateDecelerateEasing(c));
        fade.Duration = TimeSpan.FromMilliseconds(150);

        visual.StartAnimation(nameof(Visual.Scale), spring);
        visual.StartAnimation(nameof(Visual.Opacity), fade);
    }

    /// <summary>
    /// Smoothly animates a horizontal translation using Fluent spring physics
    /// (used for the sliding active pill inside <c>SegmentedVisibilityControl</c>).
    /// </summary>
    public static void AnimateHorizontalSpring(UIElement element, float targetX, bool animationsEnabled, bool immediate = false)
    {
        var visual = PrepareAnimatedVisual(element, enableTranslation: true);
        if (!animationsEnabled || immediate)
        {
            visual.StopAnimation("Translation");
            visual.Properties.InsertVector3("Translation", new Vector3(targetX, 0f, 0f));
            return;
        }

        var c = visual.Compositor;
        var spring = c.CreateSpringVector3Animation();
        spring.FinalValue = new Vector3(targetX, 0f, 0f);
        spring.DampingRatio = 0.78f;
        spring.Period = TimeSpan.FromMilliseconds(46);

        visual.StartAnimation("Translation", spring);
    }

    /// <summary>
    /// Smoothly animates element opacity (e.g., hover-revealed Cancel button or quiet hints).
    /// </summary>
    public static void AnimateOpacity(UIElement element, float targetOpacity, bool animationsEnabled, int durationMs = 150)
    {
        var visual = ElementCompositionPreview.GetElementVisual(element);
        if (!animationsEnabled)
        {
            visual.StopAnimation(nameof(Visual.Opacity));
            visual.Opacity = targetOpacity;
            return;
        }

        var c = visual.Compositor;
        var anim = c.CreateScalarKeyFrameAnimation();
        anim.InsertKeyFrame(1.0f, targetOpacity, CreatePointToPointEasing(c));
        anim.Duration = TimeSpan.FromMilliseconds(durationMs);
        visual.StartAnimation(nameof(Visual.Opacity), anim);
    }

    /// <summary>
    /// Subtle spring lift/scale feedback when dragging files over a drop zone or hovering an interactive card.
    /// </summary>
    public static void AnimateSpringScale(UIElement element, float targetScale, bool animationsEnabled)
    {
        var visual = PrepareAnimatedVisual(element, enableTranslation: false);
        if (!animationsEnabled)
        {
            visual.StopAnimation(nameof(Visual.Scale));
            visual.Scale = new Vector3(targetScale, targetScale, 1.0f);
            return;
        }

        var c = visual.Compositor;
        var spring = c.CreateSpringVector3Animation();
        spring.FinalValue = new Vector3(targetScale, targetScale, 1.0f);
        spring.DampingRatio = 0.74f;
        spring.Period = TimeSpan.FromMilliseconds(42);
        visual.StartAnimation(nameof(Visual.Scale), spring);
    }

    /// <summary>
    /// Smooth fade+glide entrance for newly discovered nearby Apple devices in <c>SendRadarWindow</c>.
    /// </summary>
    public static void AnimateListItemEntrance(UIElement item, int index, bool animationsEnabled)
    {
        var visual = PrepareAnimatedVisual(item);
        if (!animationsEnabled)
        {
            visual.Opacity = 1.0f;
            visual.Properties.InsertVector3("Translation", Vector3.Zero);
            return;
        }

        var c = visual.Compositor;
        var ease = CreateDecelerateEasing(c);
        var delay = TimeSpan.FromMilliseconds(Math.Min(index, 5) * 35);

        visual.Opacity = 0.0f;
        visual.Properties.InsertVector3("Translation", new Vector3(0f, 10f, 0f));

        var opacityAnim = c.CreateScalarKeyFrameAnimation();
        opacityAnim.InsertKeyFrame(0.0f, 0.0f);
        opacityAnim.InsertKeyFrame(1.0f, 1.0f, ease);
        opacityAnim.DelayTime = delay;
        opacityAnim.DelayBehavior = AnimationDelayBehavior.SetInitialValueBeforeDelay;
        opacityAnim.Duration = TimeSpan.FromMilliseconds(200);

        var translateAnim = c.CreateVector3KeyFrameAnimation();
        translateAnim.InsertKeyFrame(0.0f, new Vector3(0f, 10f, 0f));
        translateAnim.InsertKeyFrame(1.0f, Vector3.Zero, ease);
        translateAnim.DelayTime = delay;
        translateAnim.DelayBehavior = AnimationDelayBehavior.SetInitialValueBeforeDelay;
        translateAnim.Duration = TimeSpan.FromMilliseconds(230);

        visual.StartAnimation(nameof(Visual.Opacity), opacityAnim);
        visual.StartAnimation("Translation", translateAnim);
    }

    /// <summary>
    /// Starts a smooth, infinite concentric AirDrop radar pulse on a ring element.
    /// </summary>
    public static void StartPulseRing(
        UIElement ring,
        bool animationsEnabled,
        int durationMs = 2100,
        int delayMs = 0,
        float startScale = 0.72f,
        float endScale = 2.05f,
        float peakOpacity = 0.48f)
    {
        var visual = PrepareAnimatedVisual(ring, enableTranslation: false);
        if (!animationsEnabled)
        {
            StopPulseRing(ring);
            return;
        }

        var c = visual.Compositor;
        var ease = CreateDecelerateEasing(c);
        var duration = TimeSpan.FromMilliseconds(durationMs);
        var delay = TimeSpan.FromMilliseconds(delayMs);

        var scaleAnim = c.CreateVector3KeyFrameAnimation();
        scaleAnim.InsertKeyFrame(0.0f, new Vector3(startScale, startScale, 1.0f));
        scaleAnim.InsertKeyFrame(1.0f, new Vector3(endScale, endScale, 1.0f), ease);
        scaleAnim.Duration = duration;
        scaleAnim.DelayTime = delay;
        scaleAnim.DelayBehavior = AnimationDelayBehavior.SetInitialValueBeforeDelay;
        scaleAnim.IterationBehavior = AnimationIterationBehavior.Forever;

        var opacityAnim = c.CreateScalarKeyFrameAnimation();
        opacityAnim.InsertKeyFrame(0.0f, 0.0f);
        opacityAnim.InsertKeyFrame(0.18f, peakOpacity, ease);
        opacityAnim.InsertKeyFrame(1.0f, 0.0f, ease);
        opacityAnim.Duration = duration;
        opacityAnim.DelayTime = delay;
        opacityAnim.DelayBehavior = AnimationDelayBehavior.SetInitialValueBeforeDelay;
        opacityAnim.IterationBehavior = AnimationIterationBehavior.Forever;

        visual.StartAnimation(nameof(Visual.Scale), scaleAnim);
        visual.StartAnimation(nameof(Visual.Opacity), opacityAnim);
    }

    /// <summary>
    /// Stops an active radar or breathing pulse ring and resets its opacity cleanly.
    /// </summary>
    public static void StopPulseRing(UIElement ring)
    {
        var visual = ElementCompositionPreview.GetElementVisual(ring);
        visual.StopAnimation(nameof(Visual.Scale));
        visual.StopAnimation(nameof(Visual.Opacity));
        visual.Scale = Vector3.One;
        visual.Opacity = 0.0f;
    }

    /// <summary>
    /// Starts a gentle breathing glow behind an online status indicator dot.
    /// </summary>
    public static void StartStatusBreathing(UIElement halo, bool isActive, bool animationsEnabled)
    {
        if (!isActive || !animationsEnabled)
        {
            StopPulseRing(halo);
            return;
        }

        StartPulseRing(
            halo,
            animationsEnabled: true,
            durationMs: 2400,
            delayMs: 0,
            startScale: 0.9f,
            endScale: 2.2f,
            peakOpacity: 0.42f);
    }
}
