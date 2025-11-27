using NUnit.Framework;
[TestFixture]
public class TestInputValidation {
    [Test]
    public void TestForSQLInjection() {
        Assert.That(ValidationHelpers.IsValidInput("admin' OR '1'='1"), Is.False);
        Assert.That(ValidationHelpers.IsValidInput("abc; DROP TABLE Users;"), Is.False);
        Assert.That(ValidationHelpers.IsValidInput("-- comment"), Is.False);
        Assert.That(ValidationHelpers.IsValidInput("test); DELETE FROM Users;"), Is.False);

        Assert.That(ValidationHelpers.IsValidInput("normalUser123"), Is.True);
        Assert.That(ValidationHelpers.IsValidInput("user_test", "_"), Is.True);
    }
    [Test]
    public void TestForXSS() {
        Assert.That(ValidationHelpers.IsValidXssInput("<script>alert(1)</script>"), Is.False);
        Assert.That(ValidationHelpers.IsValidXssInput("<iframe src='malicious'></iframe>"), Is.False);
        Assert.That(ValidationHelpers.IsValidXssInput("<img src=x onerror=alert(1)>"), Is.False);
        Assert.That(ValidationHelpers.IsValidXssInput("<svg onload=alert(1)>"), Is.False);

        Assert.That(ValidationHelpers.IsValidXssInput("normal@example.com"), Is.True);
        Assert.That(ValidationHelpers.IsValidXssInput("regularinput"), Is.True);
    }
}