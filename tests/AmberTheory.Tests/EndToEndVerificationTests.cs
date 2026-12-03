using System.Threading.Tasks;
using Xunit;

namespace AmberTheory.Tests;

public class EndToEndVerificationTests
{
    [Fact]
    public async Task DiagnosticVerificationRunner_ExecutesEndToEndSuccessfully()
    {
        bool success = await DiagnosticVerificationRunner.RunVerificationAsync();
        Assert.True(success);
    }
}
