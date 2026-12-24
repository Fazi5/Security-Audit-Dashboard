using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Serilog;
using Serilog.Events;
using SecurityAuditDashboard.Core.Entities;
using SecurityAuditDashboard.Core.Interfaces;
using SecurityAuditDashboard.Infrastructure.Data;
using SecurityAuditDashboard.Infrastructure.Repositories;
using SecurityAuditDashboard.Infrastructure.Services;
using SecurityAuditDashboard.Web.Components;
using SecurityAuditDashboard.Web.Hubs;
using SecurityAuditDashboard.Web.Services;

// Configure Serilog
Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Debug()
    .MinimumLevel.Override("Microsoft", LogEventLevel.Information)
    .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
    .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
    .Enrich.FromLogContext()
    .Enrich.WithMachineName()
    .Enrich.WithThreadId()
    .WriteTo.Console(
        outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj} {Properties:j}{NewLine}{Exception}")
    .WriteTo.File(
        path: "logs/security-dashboard-.log",
        rollingInterval: RollingInterval.Day,
        retainedFileCountLimit: 30,
        outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {Message:lj} {Properties:j}{NewLine}{Exception}")
    .CreateLogger();

try
{
    Log.Information("Starting Security Audit Dashboard application");

    var builder = WebApplication.CreateBuilder(args);

    // Use Serilog for logging
    builder.Host.UseSerilog();

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddRazorPages();

// Configure Entity Framework Core with SQLite
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection") 
        ?? "Data Source=SecurityAuditDashboard.db"));

// Configure ASP.NET Core Identity
builder.Services.AddIdentity<ApplicationUser, IdentityRole>(options =>
{
    // Password settings
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireUppercase = true;
    options.Password.RequireNonAlphanumeric = true;
    options.Password.RequiredLength = 8;

    // Lockout settings
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.AllowedForNewUsers = true;

    // User settings
    options.User.RequireUniqueEmail = true;
})
.AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders();

// Configure cookie authentication
builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/Account/Login";
    options.LogoutPath = "/Account/Logout";
    options.AccessDeniedPath = "/Account/AccessDenied";
    options.ExpireTimeSpan = TimeSpan.FromHours(24);
    options.SlidingExpiration = true;
});

// Add CascadingAuthenticationState service
builder.Services.AddCascadingAuthenticationState();

// Register repositories (Scoped - one per request)
builder.Services.AddScoped<IAuditLogRepository, AuditLogRepository>();
builder.Services.AddScoped<ISecurityEventRepository, SecurityEventRepository>();
builder.Services.AddScoped<ILoginAttemptRepository, LoginAttemptRepository>();
builder.Services.AddScoped<IThreatAlertRepository, ThreatAlertRepository>();

// Register services (Scoped - one per request)
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IThreatDetectionService, ThreatDetectionService>();
builder.Services.AddScoped<ISecurityReportService, SecurityReportService>();

// Register SignalR notification service (Singleton for hub access)
builder.Services.AddSingleton<INotificationService, SignalRNotificationService>();

// Register Two-Factor Authentication service
builder.Services.AddScoped<SecurityAuditDashboard.Web.Services.ITwoFactorService, SecurityAuditDashboard.Web.Services.TwoFactorService>();

// Add SignalR for real-time features
builder.Services.AddSignalR();

// Add authorization policies
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"))
    .AddPolicy("AnalystOrAdmin", policy => policy.RequireRole("Admin", "Analyst"))
    .AddPolicy("ViewerAndAbove", policy => policy.RequireRole("Admin", "Analyst", "Viewer"));

// Register background services (Hosted Services)
builder.Services.AddHostedService<SecurityAuditDashboard.Web.BackgroundServices.SecurityScanService>();
builder.Services.AddHostedService<SecurityAuditDashboard.Web.BackgroundServices.LogCleanupService>();

var app = builder.Build();

// Initialize database and seed data
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
    var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
    
    // Ensure database is created
    await context.Database.EnsureCreatedAsync();
    
    // Seed roles
    string[] roles = { "Admin", "Analyst", "Viewer" };
    foreach (var role in roles)
    {
        if (!await roleManager.RoleExistsAsync(role))
        {
            await roleManager.CreateAsync(new IdentityRole(role));
        }
    }
    
    // Seed admin user. The password comes from AdminUser:Password (environment
    // variable AdminUser__Password). Without one, a random password is created
    // and printed once to the console, never to the log files.
    var adminEmail = "admin@securitydashboard.com";
    var configuredPassword = app.Configuration["AdminUser:Password"];
    var existingAdmin = await userManager.FindByEmailAsync(adminEmail);
    if (existingAdmin == null)
    {
        var adminPassword = string.IsNullOrWhiteSpace(configuredPassword)
            ? $"Aa1!{Convert.ToHexString(RandomNumberGenerator.GetBytes(12))}"
            : configuredPassword;

        var adminUser = new ApplicationUser
        {
            UserName = adminEmail,
            Email = adminEmail,
            FirstName = "System",
            LastName = "Administrator",
            EmailConfirmed = true,
            IsActive = true
        };
        
        var result = await userManager.CreateAsync(adminUser, adminPassword);
        if (result.Succeeded)
        {
            await userManager.AddToRoleAsync(adminUser, "Admin");
            if (string.IsNullOrWhiteSpace(configuredPassword))
            {
                Console.WriteLine($"Admin account created: {adminEmail} / {adminPassword}");
            }
        }
        else
        {
            Log.Error("Could not create the admin account: {Errors}",
                string.Join(" ", result.Errors.Select(e => e.Description)));
        }
    }
    else if (!string.IsNullOrWhiteSpace(configuredPassword)
        && !await userManager.CheckPasswordAsync(existingAdmin, configuredPassword))
    {
        // An existing database keeps its data; only the admin password changes.
        var resetToken = await userManager.GeneratePasswordResetTokenAsync(existingAdmin);
        var result = await userManager.ResetPasswordAsync(existingAdmin, resetToken, configuredPassword);
        if (result.Succeeded)
        {
            Log.Information("Admin password updated from configuration");
        }
        else
        {
            Log.Error("Could not update the admin password: {Errors}",
                string.Join(" ", result.Errors.Select(e => e.Description)));
        }
    }
}

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}

// Add Serilog request logging
app.UseSerilogRequestLogging(options =>
{
    options.MessageTemplate = "HTTP {RequestMethod} {RequestPath} responded {StatusCode} in {Elapsed:0.0000} ms";
    options.EnrichDiagnosticContext = (diagnosticContext, httpContext) =>
    {
        diagnosticContext.Set("RequestHost", httpContext.Request.Host.Value);
        diagnosticContext.Set("UserAgent", httpContext.Request.Headers["User-Agent"].FirstOrDefault());
        diagnosticContext.Set("ClientIP", httpContext.Connection.RemoteIpAddress?.ToString());
    };
});

app.UseHttpsRedirection();

app.UseAuthentication();
app.UseAuthorization();

app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();
app.MapRazorPages();

// Map SignalR hub
app.MapHub<SecurityHub>("/securityHub");

    app.Run();
}
catch (Exception ex)
{
    Log.Fatal(ex, "Application terminated unexpectedly");
}
finally
{
    Log.CloseAndFlush();
}
