namespace LocalThreat.Core;

/// <summary>
/// One request in flight; of those waiting only the newest is sent. A 429 is
/// retried once, unless a newer scan is waiting by then. Use from one thread.
/// </summary>
public sealed class SendQueue(IScanSender sender, TimeProvider time)
{
    private (Connection Connection, ScanRequest Request)? _waiting;
    private bool _running;

    public event Action<Connection, ScanRequest, SendResult>? Finished;
    /// <summary>A waiting scan was replaced by a newer one and never sent.</summary>
    public event Action<ScanRequest>? Replaced;

    public void Enqueue(Connection connection, ScanRequest request)
    {
        var old = _waiting;
        _waiting = (connection, request);
        if (old is { } o) Replaced?.Invoke(o.Request);
        if (!_running) _ = RunAsync();
    }

    public void Clear() => _waiting = null;

    private async Task RunAsync()
    {
        _running = true;
        try
        {
            while (_waiting is { } next)
            {
                _waiting = null;
                var result = await sender.SendAsync(next.Connection, next.Request);
                if (result.Status == SendStatus.Busy)
                {
                    await Task.Delay(result.RetryAfter, time);
                    if (_waiting is not null) { Replaced?.Invoke(next.Request); continue; }
                    result = await sender.SendAsync(next.Connection, next.Request);
                }
                Finished?.Invoke(next.Connection, next.Request, result);
            }
        }
        finally { _running = false; }
    }
}
