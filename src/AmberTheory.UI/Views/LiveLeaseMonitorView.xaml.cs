using System.Collections.Generic;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using AmberTheory.Core.Interfaces;
using AmberTheory.UI.ViewModels;

namespace AmberTheory.UI.Views;

public sealed partial class LiveLeaseMonitorView : Page
{
    public LiveLeaseMonitorViewModel ViewModel { get; }
    private readonly ITemplateRegistry _templateRegistry;

    public LiveLeaseMonitorView()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<LiveLeaseMonitorViewModel>();
        _templateRegistry = App.Services.GetRequiredService<ITemplateRegistry>();
        DataContext = ViewModel;
    }

    private async void QuickRunButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var template = await _templateRegistry.GetTemplateByIdAsync("net-dns-audit");
            if (template != null)
            {
                await ViewModel.StartLeaseAsync(template, new Dictionary<string, string>());
            }
        }
        catch (System.Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[LiveLeaseMonitorView] Error running quick mission: {ex}");
        }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            ViewModel.CancelLease();
        }
        catch (System.Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[LiveLeaseMonitorView] Error canceling mission: {ex}");
        }
    }
}
