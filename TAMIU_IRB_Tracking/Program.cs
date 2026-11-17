using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using TAMIU_IRB_Tracking.Authorization;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;
using TAMIU_IRB_Tracking.Security;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<MongoDbService>();
builder.Services.AddScoped<MongoUserService>();
builder.Services.AddScoped<MongoProtocolService>();
builder.Services.AddScoped<MongoNotificationService>();
builder.Services.AddScoped<MongoAuditService>();
builder.Services.AddHostedService<MongoIndexSetup>();                              // unique indexes before the first request
builder.Services.AddSingleton<TAMIU_IRB_Tracking.Email.IrbEmailSender>();          // IRB Progress Mail + IRB Account Recovery
builder.Services.AddScoped<PasswordResetService>();                                 // IRB Account Recovery
builder.Services.AddHostedService<TAMIU_IRB_Tracking.Email.EmailAlertService>();   // IRB Progress Mail
builder.Services.AddSingleton<ClamAvScanner>();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<IPasswordHasher<MongoUser>, PasswordHasher<MongoUser>>();

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.AccessDeniedPath = "/Account/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;

        // The login cookie can't be read by page scripts, isn't sent on cross-site requests,
        // and is marked Secure whenever the site itself is served over HTTPS.
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;

        // Re-check the account against MongoDB every 5 minutes. A user an admin deactivated is
        // signed out, and a role an admin changed (e.g. verifying a new account) takes effect
        // without waiting for the cookie to expire.
        options.Events.OnValidatePrincipal = async context =>
        {
            const string checkedKey = "irb.checked";
            if (context.Properties.Items.TryGetValue(checkedKey, out string? raw)
                && long.TryParse(raw, out long ticks)
                && DateTime.UtcNow - new DateTime(ticks, DateTimeKind.Utc) < TimeSpan.FromMinutes(5))
            {
                return;
            }

            var users = context.HttpContext.RequestServices.GetRequiredService<MongoUserService>();
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            string? userId = context.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);

            MongoUser? user;
            try
            {
                user = userId == null ? null : await users.GetUserByIdAsync(userId);
            }
            catch (Exception ex)
            {
                // Database hiccup: keep the current cookie rather than signing everyone out.
                logger.LogWarning(ex, "Could not re-check account {UserId}; keeping the current login", userId);
                return;
            }

            if (user == null || !user.IsActive)
            {
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                return;
            }

            string cookieRole = context.Principal?.FindFirstValue(ClaimTypes.Role) ?? string.Empty;
            string cookieName = context.Principal?.FindFirstValue(ClaimTypes.Name) ?? string.Empty;
            if (cookieRole != (user.Role ?? string.Empty) || cookieName != user.FullName)
            {
                context.ReplacePrincipal(IrbClaims.CreatePrincipal(user));
            }

            context.Properties.Items[checkedKey] = DateTime.UtcNow.Ticks.ToString();
            context.ShouldRenew = true;
        };
    });

builder.Services.AddAuthorization(options =>
{
    // Private by default: every page requires a signed-in user unless it's marked [AllowAnonymous].
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();

    options.AddPolicy(IrbRoles.AdminPolicy, p => p.RequireAssertion(c => IrbRoles.IsInAnyRole(c.User, IrbRoles.Admin)));
    options.AddPolicy(IrbRoles.ReviewerPolicy, p => p.RequireAssertion(c => IrbRoles.IsInAnyRole(c.User, IrbRoles.Reviewer)));
    options.AddPolicy(IrbRoles.PIPolicy, p => p.RequireAssertion(c => IrbRoles.IsInAnyRole(c.User, IrbRoles.PI)));
    options.AddPolicy(IrbRoles.ResearcherPolicy, p => p.RequireAssertion(c => IrbRoles.IsInAnyRole(c.User, IrbRoles.PI, IrbRoles.CoPI)));
});

// Rate limits. Used with [EnableRateLimiting("...")] on the password reset and upload actions.
// Sign-in itself is protected per account instead (AccountController.Login), so a shared IP
// address like campus Wi-Fi can't lock everyone out.
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, token) =>
    {
        context.HttpContext.Response.ContentType = "text/plain";
        await context.HttpContext.Response.WriteAsync(
            "Too many attempts from this account or address. Please wait a few minutes and try again.", token);
    };

    // 10 password reset requests per IP address every 15 minutes (stops flooding someone's inbox).
    options.AddPolicy("password-reset", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(15),
                QueueLimit = 0
            }));

    // 30 sign-up attempts per IP address every 15 minutes. Stops a script from filling the
    // admins' verification list, while people sharing campus Wi-Fi can still fix typos and retry.
    options.AddPolicy("register", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 30,
                Window = TimeSpan.FromMinutes(15),
                QueueLimit = 0
            }));

    // 20 proposal submissions per user every hour.
    options.AddPolicy("uploads", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier)
                ?? httpContext.Connection.RemoteIpAddress?.ToString()
                ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 20,
                Window = TimeSpan.FromHours(1),
                QueueLimit = 0
            }));
});

// Add services to the container.
builder.Services.AddControllersWithViews();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

app.UseHttpsRedirection();

// Security headers on every response.
//   X-Content-Type-Options   browsers must trust our Content-Type (a downloaded .pdf is never run as HTML/JS)
//   X-Frame-Options          the site can't be put in a frame on another site (clickjacking)
//   Content-Security-Policy  scripts only from this site; no inline scripts. In Development it only
//                            reports violations, so Visual Studio's browser refresh keeps working.
app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";

    const string csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
                       "img-src 'self' data:; font-src 'self'; object-src 'none'; frame-ancestors 'none'; " +
                       "form-action 'self'; base-uri 'self'";
    headers[app.Environment.IsDevelopment() ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy"] = csp;

    await next();
});

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

// After authentication, so the "uploads" limit can be counted per signed-in user.
app.UseRateLimiter();

// CSS/JS/images in wwwroot are public so the login page can be styled.
// Never put uploaded submissions in wwwroot. Serve them through a controller action that checks access.
app.MapStaticAssets().AllowAnonymous();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();


app.Run();
