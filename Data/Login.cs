using Microsoft.Data.Sqlite;

namespace SafeVault.Data
{
    public class LoginService
    {
        private readonly string _connectionString;

        public LoginService()
        {
            _connectionString = "Data Source=Data/database.sqlite";
        }

        public bool LoginUser(string username, string password)
        {
            string allowedPasswordSpecials = "!@#$%^&*?";
            if (!ValidationHelpers.IsValidInput(username))
                return false;

            if (!ValidationHelpers.IsValidInput(password, allowedPasswordSpecials))
                return false;
            
            if (!ValidationHelpers.IsValidXssInput(username))
                return false;
            
            if (!ValidationHelpers.IsValidXssInput(password))
                return false;

            string query = @"SELECT COUNT(1) 
                             FROM Users 
                             WHERE Username = @Username AND Password = @Password";

            using (var connection = new SqliteConnection(_connectionString))
            using (var command = new SqliteCommand(query, connection))
            {
                command.Parameters.AddWithValue("@Username", username);
                command.Parameters.AddWithValue("@Password", password);

                connection.Open();

                int count = Convert.ToInt32(command.ExecuteScalar());
                return count > 0;
            }
        }

    }
}
