public static class ValidationHelpers
{
    public static bool IsValidInput(string input, string allowedSpecialCharacters = "")
    {
        if (string.IsNullOrEmpty(input))
            return false;

        var validCharacters = allowedSpecialCharacters.ToHashSet();

        return input.All(c => char.IsLetterOrDigit(c) || validCharacters.Contains(c));
    }

    public static bool IsValidXssInput(string input)
{
    if (string.IsNullOrEmpty(input))
        return true;

    string lowered = input.ToLowerInvariant();

    if (lowered.Contains("<script") ||
        lowered.Contains("<iframe") ||
        lowered.Contains("onerror=") ||
        lowered.Contains("onload=") ||
        lowered.Contains("<img") ||
        lowered.Contains("<svg") ||
        lowered.Contains("<object"))
    {
        return false;
    }

    return true;
}
}