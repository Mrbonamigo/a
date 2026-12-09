using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Aipc.DesignSystem.Controls;

public enum GovernanceState
{
    Verified,
    Exception,
    Violation,
    Unknown
}

public sealed partial class StatusBadge : UserControl
{
    public static readonly StyledProperty<string> LabelProperty =
        AvaloniaProperty.Register<StatusBadge, string>(nameof(Label), string.Empty);

    public static readonly StyledProperty<GovernanceState> StateProperty =
        AvaloniaProperty.Register<StatusBadge, GovernanceState>(nameof(State), GovernanceState.Unknown);

    public string Label
    {
        get => GetValue(LabelProperty);
        set => SetValue(LabelProperty, value);
    }

    public GovernanceState State
    {
        get => GetValue(StateProperty);
        set => SetValue(StateProperty, value);
    }

    public StatusBadge()
    {
        InitializeComponent();
        LabelText.Text = Label;
        ApplyState(State);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == LabelProperty && LabelText is not null)
        {
            LabelText.Text = change.GetNewValue<string>();
        }
        else if (change.Property == StateProperty && BadgeBorder is not null)
        {
            ApplyState(change.GetNewValue<GovernanceState>());
        }
    }

    private void ApplyState(GovernanceState state)
    {
        var (glyph, resourceKey) = state switch
        {
            GovernanceState.Verified => ("✓", "Aipc.Brush.Verified"),
            GovernanceState.Exception => ("!", "Aipc.Brush.Exception"),
            GovernanceState.Violation => ("×", "Aipc.Brush.Violation"),
            _ => ("?", "Aipc.Brush.Unknown")
        };
        GlyphText.Text = glyph;
        if (Application.Current?.TryFindResource(resourceKey, out var resource) == true && resource is IBrush brush)
        {
            GlyphText.Foreground = brush;
            LabelText.Foreground = brush;
            BadgeBorder.BorderBrush = brush;
        }
    }
}
