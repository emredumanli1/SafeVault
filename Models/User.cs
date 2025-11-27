namespace SafeVault.Models
{
    public class User
    {
        public int UserID { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }

        public string PasswordHash { get; set; }
        public string Role { get; set; } = "user";
    }

    public class UserInput
    {
        public string Username { get; set; }
        public string Password { get; set; }
    }

    public class RegisterInput
    {
        public string Username { get; set; }
        public string Email { get; set; }
        public string Password { get; set; }
        public string ConfirmPassword { get; set; }
    }
}