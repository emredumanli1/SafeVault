using NUnit.Framework;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Services;
using SafeVault.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.AspNetCore.Authorization;


namespace SafeVault.Tests
{
    [TestFixture]
    public class AuthTests
    {
        private SafeVaultDbContext _db;
        private UserManager<IdentityUser> _userManager;
        private RoleManager<IdentityRole> _roleManager;
        private JwtTokenService _jwtService;
        private AuthController _controller;

        [SetUp]
        public async Task Setup()
        {
            var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
                .UseInMemoryDatabase("TestDB")
                .Options;

            _db = new SafeVaultDbContext(options);

            var userStore = new UserStore<IdentityUser>(_db);
            var roleStore = new RoleStore<IdentityRole>(_db);

            _roleManager = new RoleManager<IdentityRole>(
                roleStore,
                [new RoleValidator<IdentityRole>()],
                new UpperInvariantLookupNormalizer(),
                new IdentityErrorDescriber(),
                null
            );

            _userManager = new UserManager<IdentityUser>(
                userStore,
                null,
                new PasswordHasher<IdentityUser>(),
                [new UserValidator<IdentityUser>()],
                [new PasswordValidator<IdentityUser>()],
                new UpperInvariantLookupNormalizer(),
                new IdentityErrorDescriber(),
                null,
                NullLogger<UserManager<IdentityUser>>.Instance
            );

            _jwtService = new JwtTokenService();
            _controller = new AuthController(_userManager, _roleManager, _jwtService);

            if (!await _roleManager.RoleExistsAsync("user"))
                await _roleManager.CreateAsync(new IdentityRole("user"));

            if (!await _roleManager.RoleExistsAsync("admin"))
                await _roleManager.CreateAsync(new IdentityRole("admin"));

            if (!await _roleManager.RoleExistsAsync("guest"))
                await _roleManager.CreateAsync(new IdentityRole("guest"));
        }

        [Test]
        public async Task Valid_Registration_Should_Succeed()
        {
            var input = new RegisterInput
            {
                Username = "testuser",
                Email = "test@example.com",
                Password = "StrongPass123!",
                ConfirmPassword = "StrongPass123!"
            };

            var result = await _controller.Register(input) as OkObjectResult;

            Assert.That(result, Is.Not.Null);
            Assert.That(result.StatusCode, Is.EqualTo(200));
        }

        [Test]
        public async Task Registration_With_Weak_Password_Should_Fail()
        {
            var input = new RegisterInput
            {
                Username = "weakuser",
                Email = "weak@example.com",
                Password = "123",
                ConfirmPassword = "123"
            };

            var result = await _controller.Register(input) as BadRequestObjectResult;

            Assert.That(result, Is.Not.Null);
        }

        [Test]
        public async Task Registration_With_Duplicate_Username_Should_Fail()
        {
            var input = new RegisterInput
            {
                Username = "duplicate",
                Email = "dup@example.com",
                Password = "StrongPass123!",
                ConfirmPassword = "StrongPass123!"
            };

            await _controller.Register(input);

            var result = await _controller.Register(input) as BadRequestObjectResult;

            Assert.That(result, Is.Not.Null);
        }

        [Test]
        public async Task Valid_Login_Should_Return_Token()
        {
            await _controller.Register(new RegisterInput
            {
                Username = "loginuser",
                Email = "login@example.com",
                Password = "Password123!",
                ConfirmPassword = "Password123!"
            });

            var result = await _controller.Login(new UserInput
            {
                Username = "loginuser",
                Password = "Password123!"
            }) as OkObjectResult;

            Assert.That(result, Is.Not.Null);
            dynamic data = result.Value;

            Assert.That(data.Token, Is.Not.Null);
        }

        [Test]
        public async Task Login_With_Wrong_Password_Should_Fail()
        {
            await _controller.Register(new RegisterInput
            {
                Username = "wrongpass",
                Email = "wp@example.com",
                Password = "Password123!",
                ConfirmPassword = "Password123!"
            });

            var result = await _controller.Login(new UserInput
            {
                Username = "wrongpass",
                Password = "nottherightone"
            }) as UnauthorizedObjectResult;

            Assert.That(result, Is.Not.Null);
        }

        [Test]
        public async Task Login_With_Nonexistent_User_Should_Fail()
        {
            var result = await _controller.Login(new UserInput
            {
                Username = "idontexist",
                Password = "whatever"
            }) as UnauthorizedObjectResult;

            Assert.That(result, Is.Not.Null);
        }

        [Test]
        public void AdminDashboard_Should_Allow_Only_Admin_Role()
        {
            var method = typeof(AuthController).GetMethod("AdminDashboard");
            var attrs = method.GetCustomAttributes(typeof(AuthorizeAttribute), true);

            Assert.That(attrs.Length, Is.GreaterThan(0));

            var authAttr = (AuthorizeAttribute)attrs[0];

            Assert.That(authAttr.Roles, Is.EqualTo("admin"));
        }

        [Test]
        public async Task Authenticated_User_Should_Access_Profile()
        {
            var regInput = new RegisterInput
            {
                Username = "user1",
                Email = "u1@test.com",
                Password = "Password123!"
            };

            await _controller.Register(regInput);

            var loginInput = new UserInput
            {
                Username = "user1",
                Password = "Password123!"
            };

            var loginResult = await _controller.Login(loginInput) as OkObjectResult;
            var token = (string)loginResult.Value.GetType().GetProperty("Token").GetValue(loginResult.Value);

            var httpContext = new DefaultHttpContext();
            httpContext.User = _jwtService.ValidateToken(token);
            _controller.ControllerContext = new ControllerContext { HttpContext = httpContext };

            var result = _controller.Profile() as OkObjectResult;

            Assert.That(result, Is.Not.Null);
            Assert.That(result.StatusCode, Is.EqualTo(200));
            Assert.That(result.Value, Is.Not.Null);
        }

        [Test]
        public async Task Any_Role_Should_Access_Guest_Endpoint()
        {
            var regInput = new RegisterInput
            {
                Username = "guestUser",
                Email = "g@test.com",
                Password = "Password123!"
            };

            await _controller.Register(regInput);

            var user = await _userManager.FindByNameAsync("guestUser");
            await _userManager.AddToRoleAsync(user, "guest");

            var loginInput = new UserInput
            {
                Username = "guestUser",
                Password = "Password123!"
            };

            var loginResult = await _controller.Login(loginInput) as OkObjectResult;
            var token = (string)loginResult.Value.GetType().GetProperty("Token").GetValue(loginResult.Value);

            var httpContext = new DefaultHttpContext();
            httpContext.User = _jwtService.ValidateToken(token);
            _controller.ControllerContext = new ControllerContext { HttpContext = httpContext };

            var result = _controller.GuestPage() as OkObjectResult;

            Assert.That(result, Is.Not.Null);
            Assert.That(result.StatusCode, Is.EqualTo(200));
            Assert.That(result.Value, Is.EqualTo("Guest-accessible endpoint"));
        }


    }

    
    
}
