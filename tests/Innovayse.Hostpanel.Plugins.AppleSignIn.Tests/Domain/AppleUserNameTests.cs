using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.AppleSignIn.Tests.Domain;

/// <summary>The one-time <c>user</c> field is read defensively and only for the name.</summary>
public sealed class AppleUserNameTests
{
    /// <summary>The documented shape gives the given and family name.</summary>
    [Fact]
    public void Parse_ReadsTheDocumentedShape()
    {
        var name = AppleUserName.Parse(AppleSamples.UserField("Ada", "Lovelace", AppleSamples.Email));

        Assert.Equal("Ada", name.GivenName);
        Assert.Equal("Lovelace", name.FamilyName);
    }

    /// <summary>Anything unexpected reads as no name and never throws.</summary>
    /// <param name="field">The field.</param>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{\"name\":\"Ada\"}")]
    [InlineData("{\"email\":\"person@example.com\"}")]
    [InlineData("{\"name\":{\"firstName\":42,\"lastName\":null}}")]
    public void Parse_AnswersNoNameForAnythingElse(string? field)
    {
        var name = AppleUserName.Parse(field);

        Assert.Null(name.GivenName);
        Assert.Null(name.FamilyName);
    }

    /// <summary>A field longer than the bound is not parsed at all.</summary>
    [Fact]
    public void Parse_RefusesAFieldOverTheBound()
    {
        var field = AppleSamples.UserField(new string('a', AppleUserName.MaxFieldLength), "B", AppleSamples.Email);

        Assert.Null(AppleUserName.Parse(field).GivenName);
    }

    /// <summary>A long name is cut to what the host stores; a name with control characters is dropped.</summary>
    [Fact]
    public void Parse_CutsLongNamesAndDropsControlCharacters()
    {
        var name = AppleUserName.Parse(AppleSamples.UserField(new string('a', 300), "Bad\u0007Name", AppleSamples.Email));

        Assert.Equal(SignInLimits.MaxNameLength, name.GivenName?.Length);
        Assert.Null(name.FamilyName);
    }
}
