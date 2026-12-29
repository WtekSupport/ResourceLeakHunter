using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace ResourceLeakHunter.UI;

public sealed class SparklineChart : Canvas
{
    private static readonly Brush DefaultStrokeBrush = CreateFrozen(Color.FromRgb(0x38, 0xBD, 0xF8));
    private static readonly Brush GridLineBrush = CreateFrozen(Color.FromRgb(0x25, 0x30, 0x3B));
    private static readonly Brush GridTopBrush = CreateFrozen(Color.FromRgb(0x20, 0x2A, 0x34));
    private static readonly DoubleCollection GridDash = CreateFrozenDash();

    private static SolidColorBrush CreateFrozen(Color color)
    {
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }

    private static DoubleCollection CreateFrozenDash()
    {
        var d = new DoubleCollection { 3, 3 };
        d.Freeze();
        return d;
    }

    public static readonly DependencyProperty ValuesProperty =
        DependencyProperty.Register(
            nameof(Values),
            typeof(IReadOnlyList<double>),
            typeof(SparklineChart),
            new PropertyMetadata(null, OnChartPropertyChanged));

    public static readonly DependencyProperty StrokeColorProperty =
        DependencyProperty.Register(
            nameof(StrokeColor),
            typeof(Brush),
            typeof(SparklineChart),
            new PropertyMetadata(DefaultStrokeBrush, OnChartPropertyChanged));

    public static readonly DependencyProperty ShowGridProperty =
        DependencyProperty.Register(
            nameof(ShowGrid),
            typeof(bool),
            typeof(SparklineChart),
            new PropertyMetadata(false, OnChartPropertyChanged));

    public IReadOnlyList<double>? Values
    {
        get => (IReadOnlyList<double>?)GetValue(ValuesProperty);
        set => SetValue(ValuesProperty, value);
    }

    public Brush StrokeColor
    {
        get => (Brush)GetValue(StrokeColorProperty);
        set => SetValue(StrokeColorProperty, value);
    }

    public bool ShowGrid
    {
        get => (bool)GetValue(ShowGridProperty);
        set => SetValue(ShowGridProperty, value);
    }

    public SparklineChart()
    {
        ClipToBounds = true;
        SizeChanged += (_, _) => Redraw();
    }

    private static void OnChartPropertyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is SparklineChart chart)
            chart.Redraw();
    }

    private void Redraw()
    {
        Children.Clear();
        double w = ActualWidth;
        double h = ActualHeight;
        if (w <= 4 || h <= 4) return;

        var vals = Values;
        if (vals is null || vals.Count < 2)
        {
            if (ShowGrid)
            {
                Children.Add(new Line
                {
                    X1 = 4, X2 = w - 4, Y1 = h / 2, Y2 = h / 2,
                    Stroke = GridLineBrush,
                    StrokeThickness = 1,
                    StrokeDashArray = GridDash
                });
            }
            return;
        }

        const double pad = 4;
        if (ShowGrid)
        {
            Children.Add(new Line
            {
                X1 = pad, X2 = w - pad, Y1 = h - pad, Y2 = h - pad,
                Stroke = GridLineBrush,
                StrokeThickness = 1
            });
            Children.Add(new Line
            {
                X1 = pad, X2 = w - pad, Y1 = pad, Y2 = pad,
                Stroke = GridTopBrush,
                StrokeThickness = 1,
                StrokeDashArray = GridDash
            });
        }

        double min = vals[0];
        double max = vals[0];
        for (int i = 1; i < vals.Count; i++)
        {
            if (vals[i] < min) min = vals[i];
            if (vals[i] > max) max = vals[i];
        }
        double span = Math.Max(1e-9, max - min);

        var linePts = new PointCollection(vals.Count);
        var areaPts = new PointCollection(vals.Count + 2)
        {
            new(pad, h - pad)
        };

        for (int i = 0; i < vals.Count; i++)
        {
            double x = pad + ((double)i / (vals.Count - 1)) * (w - pad * 2);
            double y = (h - pad) - ((vals[i] - min) / span) * (h - pad * 2);
            var pt = new Point(x, y);
            linePts.Add(pt);
            areaPts.Add(pt);
        }
        areaPts.Add(new Point(w - pad, h - pad));
        linePts.Freeze();
        areaPts.Freeze();

        Color baseColor = (StrokeColor as SolidColorBrush)?.Color ?? Color.FromRgb(0x38, 0xBD, 0xF8);
        var fillBrush = CreateFrozen(Color.FromArgb(0x2E, baseColor.R, baseColor.G, baseColor.B));

        Children.Add(new Polygon
        {
            Points = areaPts,
            Fill = fillBrush,
            StrokeThickness = 0
        });

        Children.Add(new Polyline
        {
            Points = linePts,
            Stroke = StrokeColor,
            StrokeThickness = ShowGrid ? 2.0 : 1.7,
            StrokeLineJoin = PenLineJoin.Round,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round
        });
    }
}
