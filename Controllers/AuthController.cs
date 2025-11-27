using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using SafeVault.Services;
using System.Security.Claims;

[ApiController]
[Route("auth")]
public class AuthController : ControllerBase
{
    private readonly UserManager<IdentityUser> _userManager;
    private readonly RoleManager<IdentityRole> _roleManager;
    private readonly JwtTokenService _jwtTokenService;

    public AuthController(
        UserManager<IdentityUser> userManager,
        RoleManager<IdentityRole> roleManager,
        JwtTokenService jwtTokenService)
    {
        _userManager = userManager;
        _roleManager = roleManager;
        _jwtTokenService = jwtTokenService;
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromForm] RegisterInput input)
    {
        var user = new IdentityUser
        {
            UserName = input.Username,
            Email = input.Email
        };

        var result = await _userManager.CreateAsync(user, input.Password);

        if (!result.Succeeded)
            return BadRequest(result.Errors);

        if (!await _roleManager.RoleExistsAsync("user"))
            await _roleManager.CreateAsync(new IdentityRole("user"));

        await _userManager.AddToRoleAsync(user, "user");

        return Ok("User created");
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromForm] UserInput input)
    {
        var user = await _userManager.FindByNameAsync(input.Username);

        if (user == null)
            return Unauthorized("User not found");

        if (!await _userManager.CheckPasswordAsync(user, input.Password))
            return Unauthorized("Invalid password");

        var roles = await _userManager.GetRolesAsync(user);

        var token = _jwtTokenService.GenerateToken(user, roles);

        return Ok(new
        {
            Message = "Login successful",
            Token = token
        });
    }

    [Authorize(Roles = "admin")]
    [HttpGet("admin/dashboard")]
    public IActionResult AdminDashboard()
    {
        return Ok("Only admin can access this!");
    }

    [Authorize(Roles = "user,admin")]
    [HttpGet("profile")]
    public IActionResult Profile()
    {
        var username = User.FindFirstValue(ClaimTypes.Name);
        var role = User.FindFirstValue(ClaimTypes.Role);

        return Ok(new
        {
            Message = "Logged-in user profile",
            Username = username,
            Role = role
        });
    }

    [Authorize(Roles = "guest,user,admin")]
    [HttpGet("guest-page")]
    public IActionResult GuestPage()
    {
        var username = User.FindFirstValue(ClaimTypes.Name);
        var role = User.FindFirstValue(ClaimTypes.Role);

        return Ok("Guest-accessible endpoint");
}
}
