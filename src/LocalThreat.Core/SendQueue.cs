namespace LocalThreat.Core;

/// <summary>
/// One request in flight; of those waiting only each capsuleer's newest is
/// sent. A 429 is retried once, unless a newer scan replaces it meanwhile.
/// Use from one thread.
/// </summary>
public sealed class SendQueue(IScanSender sender, TimeProvider time)
{
    private readonly List<(Connection Connection, ScanRequest Request)> _waiting = [];
    private bool _running;
    private int _generation;

    public event Action<Connection, ScanRequest, SendResult>? Finished;
    /// <summary>A waiting scan was replaced by a newer one and never sent.</summary>
    public event Action<ScanRequest>? Replaced;

    public void Enqueue(Connection connection, ScanRequest request)
    {
        var i = NewerThan(request);
        if (i >= 0)
        {
            var old = _waiting[i].Request;
            _waiting[i] = (connection, request);
            Replaced?.Invoke(old);
        }
        else _waiting.Add((connection, request));
        if (!_running) _ = RunAsync();
    }

    /// <summary>Drops everything not sent yet, including a scan waiting for its retry.</summary>
    public void Clear()
    {
        _waiting.Clear();
        _generation++;
    }

    private int NewerThan(ScanRequest request) => _waiting.FindIndex(w => w.Request.Character == request.Character);

    private async Task RunAsync()
    {
        _running = true;
        try
        {
            while (_waiting.Count > 0)
            {
                var (connection, request) = _waiting[0];
                _waiting.RemoveAt(0);
                var generation = _generation;
                var result = await sender.SendAsync(connection, request);
                if (result.Status == SendStatus.Busy && generation == _generation)
                {
                    await Task.Delay(result.RetryAfter, time);
                    if (generation != _generation) continue;
                    if (NewerThan(request) >= 0)
                    {
                        Replaced?.Invoke(request);
                        continue;
                    }
                    result = await sender.SendAsync(connection, request);
                }
                Finished?.Invoke(connection, request, result);
            }
        }
        finally
        {
            _running = false;
        }
    }
}
