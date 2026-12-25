using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NetComMonitor.Collector;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "NetComMonitorCollector");
builder.Services.AddHostedService<CollectorWorker>();
await builder.Build().RunAsync();
