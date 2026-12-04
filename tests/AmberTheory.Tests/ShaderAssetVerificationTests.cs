using System.IO;
using Xunit;

namespace AmberTheory.Tests;

public class ShaderAssetVerificationTests
{
    private static string FindSolutionRoot()
    {
        var current = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(current))
        {
            if (File.Exists(Path.Combine(current, "AmberTheory.sln")))
            {
                return current;
            }
            current = Directory.GetParent(current)?.FullName;
        }
        return @"c:\C_AGENT_BUILDER";
    }

    [Theory]
    [InlineData("Effects/Win2D/AmberTheoryGlow.hlsl")]
    [InlineData("Effects/Win2D/AmberTheoryRadarScan.hlsl")]
    [InlineData("Effects/Win2D/AmberTheoryCyberGrid.hlsl")]
    [InlineData("Effects/Win2D/AmberTheoryElectricShield.hlsl")]
    [InlineData("Effects/Win2D/AmberTheoryNeuralSynapse.hlsl")]
    [InlineData("Graphics/Shaders/AmberTheoryComposite.hlsl")]
    public void ShaderFiles_Exist_AndContainValidEntrypoints(string relativePath)
    {
        var root = FindSolutionRoot();
        var fullPath = Path.Combine(root, "src", "AmberTheory.UI", relativePath);

        Assert.True(File.Exists(fullPath), $"Shader file should exist at {fullPath}");

        var content = File.ReadAllText(fullPath);
        Assert.NotEmpty(content);

        // Win2D shaders must declare D2D_PS_ENTRY or D2D_ENTRY
        // Direct3D shaders must declare VSMain/PSMain
        var hasValidEntry = content.Contains("D2D_PS_ENTRY") || 
                             content.Contains("PSMain") || 
                             content.Contains("VSMain");
        Assert.True(hasValidEntry, $"Shader {relativePath} must contain valid HLSL entry points.");
    }

    [Fact]
    public void Win2DTargets_And_Props_AreConfigured()
    {
        var root = FindSolutionRoot();
        var targetsPath = Path.Combine(root, "src", "AmberTheory.UI", "Effects", "Win2D", "AmberTheory.Win2D.targets");
        var propsPath = Path.Combine(root, "src", "AmberTheory.UI", "Effects", "Win2D", "AmberTheory.Win2D.props");

        Assert.True(File.Exists(targetsPath));
        Assert.True(File.Exists(propsPath));

        var targetsContent = File.ReadAllText(targetsPath);
        Assert.Contains("CompileAmberTheoryWin2DShader", targetsContent);
    }
}
