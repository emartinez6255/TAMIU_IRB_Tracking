using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using TAMIU_IRB_Tracking.Data;
using TAMIU_IRB_Tracking.Models;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using TAMIU_IRB_Tracking.Authorization;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<MongoDbService>();
builder.Services.AddScoped<MongoUserService>();
builder.Services.AddScoped<MongoProtocolService>();
builder.Services.AddScoped<IPasswordHasher<MongoUser>, PasswordHasher<MongoUser>>();

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.AccessDeniedPath = "/Account/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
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

builder.Services.AddDbContext<ApplicationDbContext>(options => options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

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
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

// CSS/JS/images in wwwroot are public so the login page can be styled.
// Never put uploaded submissions in wwwroot. Serve them through a controller action that checks access.
app.MapStaticAssets().AllowAnonymous();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();


app.Run();
