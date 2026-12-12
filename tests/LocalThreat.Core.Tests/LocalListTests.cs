using LocalThreat.Core;

namespace LocalThreat.Core.Tests;

public class LocalListTests
{
    [Theory]
    [InlineData("Vexa Morrow\r\nAshen Kirov")]
    [InlineData("Vexa Morrow\nAshen Kirov\n")]
    [InlineData("Vexa Morrow\rAshen Kirov")]
    [InlineData(" Vexa Morrow\t\r\n\r\n\u00a0Ashen Kirov")]
    public void Splits_and_trims(string text) =>
        Assert.Equal(["Vexa Morrow", "Ashen Kirov"], LocalList.Parse(text)!);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" \n ")]
    [InlineData("https://threat.example.com/s/abc")]
    [InlineData("hunter2!$")]
    [InlineData("Vexa Morrow\nsome chat: hello\nAshen Kirov")]
    [InlineData("local-threat:v1:https://threat.example.com/api/v1/scans#abc")]
    public void Refuses_anything_that_is_not_names(string? text) => Assert.Null(LocalList.Parse(text));

    [Fact]
    public void Enforces_the_servers_limits()
    {
        string Lines(int n) => string.Join("\r\n", Enumerable.Range(0, n).Select(i => "Name " + i));
        Assert.Equal(5000, LocalList.Parse(Lines(5000))!.Count);
        Assert.Equal(5000, LocalList.Parse(Lines(5000) + "\r\n")!.Count);
        Assert.Null(LocalList.Parse(Lines(5001)));
        Assert.Null(LocalList.Parse("Vexa Morrow\n" + new string(' ', 256 * 1024)));
    }

    [Fact]
    public void Picks_the_capsuleer_last_in_front_ignoring_case()
    {
        var names = LocalList.Parse("Ashen Kirov\nADAM Shwarts\nvexa morrow")!;
        Assert.Equal("Vexa Morrow", LocalList.Pick(names, ["Korrin Thale", "Vexa Morrow", "adam Shwarts"]));
        Assert.Null(LocalList.Pick(names, ["Korrin Thale"]));
    }
}
