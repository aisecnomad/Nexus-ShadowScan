class Prompt
{
    private const string Body = """"
        Prefix: """a quoted sample"""
        AgentBuilder("inert");
        """";
    public string Render() => Body.Trim();
}
