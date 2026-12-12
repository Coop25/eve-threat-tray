using System.Windows.Input;
using LocalThreat.App;

namespace LocalThreat.App.Tests;

public class HotkeyTests
{
    [Theory]
    [InlineData("Ctrl+Alt+L")]
    [InlineData("Ctrl+Shift+1")]
    [InlineData("F9")]
    [InlineData("Shift+F12")]
    [InlineData("Ctrl+OemPlus")]
    public void Round_trips(string text) => Assert.Equal(text, Hotkey.Parse(text).ToString());

    [Theory]
    [InlineData("")]
    [InlineData("L")]
    [InlineData("Win+L")]
    [InlineData("Ctrl+Nope")]
    [InlineData("Ctrl+LeftAlt")]
    public void Falls_back_to_the_default(string text) => Assert.Equal(Hotkey.Default, Hotkey.Parse(text));

    [Fact]
    public void Needs_a_modifier_or_a_function_key()
    {
        Assert.False(new Hotkey(ModifierKeys.None, Key.A).Valid);
        Assert.False(new Hotkey(ModifierKeys.Windows, Key.A).Valid);
        Assert.True(new Hotkey(ModifierKeys.None, Key.F5).Valid);
        Assert.True(new Hotkey(ModifierKeys.Alt, Key.A).Valid);
    }
}
