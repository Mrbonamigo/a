using Aipc.AuthorityCanvas;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;

namespace Aipc.Workbench.App;

public sealed class AuthorityCanvasControl : Control
{
    private readonly AuthorityCanvasEngine _engine = new();
    private CanvasViewport _viewport = new(2_000, 1_500, 1_440, 900, 0.8);
    private AuthorityCanvasGraph? _graph;
    private long _epoch = 1_786_201_000L;
    private PathMode _mode = PathMode.All;
    private Point? _panStart;
    private CanvasViewport? _panOrigin;

    public AuthorityCanvasGraph? Graph { get => _graph; set { _graph = value; InvalidateVisual(); } }
    public CanvasViewport Viewport { get => _viewport; set { _viewport = value; InvalidateVisual(); } }
    public long Epoch { get => _epoch; set { _epoch = value; InvalidateVisual(); } }
    public PathMode Mode { get => _mode; set { _mode = value; InvalidateVisual(); } }
    public CanvasFrame? LastFrame { get; private set; }
    public event EventHandler<CanvasFrame>? FrameChanged;

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        context.FillRectangle(new SolidColorBrush(Color.Parse("#071017")), Bounds);
        if (_graph is null || Bounds.Width <= 0 || Bounds.Height <= 0) return;
        var viewport = _viewport with { Width = Bounds.Width, Height = Bounds.Height };
        var frame = _engine.Frame(_graph, viewport, _epoch, _mode);
        LastFrame = frame;
        var visible = frame.Nodes.ToDictionary(node => node.Id, StringComparer.Ordinal);
        var all = _graph.Nodes.ToDictionary(node => node.Id, StringComparer.Ordinal);
        var standardPen = new Pen(new SolidColorBrush(Color.Parse("#294253")), frame.Tier == SemanticZoomTier.Overview ? 0.7 : 1.1);
        var bypassPen = new Pen(new SolidColorBrush(Color.Parse("#F06A73")), 1.8, dashStyle: new DashStyle([4, 3], 0));
        var consequencePen = new Pen(new SolidColorBrush(Color.Parse("#5CC8FF")), 1.4);
        foreach (var edge in frame.Edges)
        {
            if (!all.TryGetValue(edge.From, out var from) || !all.TryGetValue(edge.To, out var to)) continue;
            var first = ToScreen(from, viewport); var second = ToScreen(to, viewport);
            var pen = edge.Kind == "bypass" ? bypassPen : edge.Kind == "reaches_consequence" ? consequencePen : standardPen;
            context.DrawLine(pen, first, second);
        }
        var radius = frame.Tier switch { SemanticZoomTier.Overview => 2.2, SemanticZoomTier.Clusters => 4.2, _ => 6.5 };
        foreach (var node in visible.Values)
        {
            var point = ToScreen(node, viewport);
            var consequence = node.Id.StartsWith("consequence:", StringComparison.Ordinal);
            var fill = new SolidColorBrush(consequence ? Color.Parse("#5CC8FF") : node.Synthetic ? Color.Parse("#5A7B8D") : Color.Parse("#56D6C9"));
            context.DrawEllipse(fill, null, point, radius, radius);
            if (frame.Tier == SemanticZoomTier.Detail && !node.Synthetic) context.DrawEllipse(null, new Pen(new SolidColorBrush(Color.Parse("#E6F0F5")), 1), point, radius + 3, radius + 3);
        }
        FrameChanged?.Invoke(this, frame);
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        Viewport = Viewport.ZoomAt(e.Delta.Y > 0 ? 1.15 : 1 / 1.15);
        e.Handled = true;
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        _panStart = e.GetPosition(this); _panOrigin = Viewport; e.Pointer.Capture(this); e.Handled = true;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        if (_panStart is null || _panOrigin is null || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        var current = e.GetPosition(this);
        var delta = current - _panStart.Value;
        Viewport = _panOrigin.Pan(-delta.X / _panOrigin.Zoom, -delta.Y / _panOrigin.Zoom);
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        _panStart = null; _panOrigin = null; e.Pointer.Capture(null); e.Handled = true;
    }

    private static Point ToScreen(CanvasNode node, CanvasViewport viewport) => new((node.X - viewport.CenterX) * viewport.Zoom + viewport.Width / 2, (node.Y - viewport.CenterY) * viewport.Zoom + viewport.Height / 2);
}
