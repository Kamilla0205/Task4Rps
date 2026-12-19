using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

var builder = WebApplication.CreateBuilder(args);

var port = Environment.GetEnvironmentVariable("PORT") ?? "8080";
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();

// In-memory store for active round commitments (no DB/state persistence needed)
var rounds = new ConcurrentDictionary<string, RoundSecret>();

// 1. Start a round: Computer picks a move secretly & returns HMAC-SHA256(key, move)
app.MapPost("/api/new-round", (NewRoundRequest req) =>
{
    var moves = SanitizeMoves(req.Moves);
    if (moves is null)
        return Results.BadRequest(new { error = "Moves must be an odd number (>= 3) of unique non-empty names." });

    var computerIndex = RandomNumberGenerator.GetInt32(0, moves.Count);
    var computerMove = moves[computerIndex];

    var keyBytes = RandomNumberGenerator.GetBytes(32); // 256-bit secret key
    var keyHex = Convert.ToHexString(keyBytes).ToLowerInvariant();
    var hmacHex = ComputeHmacSha256(keyHex, computerMove);

    var roundId = Guid.NewGuid().ToString("N");
    rounds[roundId] = new RoundSecret(computerIndex, computerMove, keyHex, hmacHex, moves);

    return Results.Ok(new { roundId, hmac = hmacHex });
});

// 2. User picks a move: Reveal computer move, result, and secret key for HMAC verification
app.MapPost("/api/play", (PlayRequest req) =>
{
    if (!rounds.TryRemove(req.RoundId, out var secret))
        return Results.BadRequest(new { error = "Round not found or already finished. Start a new round." });

    var playerIndex = req.PlayerIndex;
    if (playerIndex < 0 || playerIndex >= secret.Moves.Count)
        return Results.BadRequest(new { error = "Invalid move index." });

    var n = secret.Moves.Count;
    var k = (n - 1) / 2;
    var diff = (playerIndex - secret.ComputerIndex + n) % n;

    // Order rule: each move beats the previous k moves (wrapping around)
    // Example: [Rock, Paper, Scissors] -> Paper(1) beats Rock(0), Scissors(2) beats Paper(1), Rock(0) beats Scissors(2)
    string result = diff == 0 ? "Draw" : (diff <= k ? "Win" : "Lose");

    return Results.Ok(new
    {
        playerMove = secret.Moves[playerIndex],
        computerMove = secret.ComputerMove,
        result,
        key = secret.KeyHex,
        hmac = secret.HmacHex
    });
});

// 3. Part 2: AI Help Bot (answers natural-language questions about the current moves & rules)
app.MapPost("/api/ask", (AskRequest req) =>
{
    var moves = SanitizeMoves(req.Moves) ?? new List<string> { "Rock", "Paper", "Scissors" };
    var question = (req.Question ?? "").Trim();
    if (string.IsNullOrEmpty(question))
        return Results.Ok(new { answer = "Ask me anything about the current moves, rules, strategy, or HMAC fairness!" });

    var answer = AnswerQuestion(question, moves);
    return Results.Ok(new { answer });
});

app.Run();

static List<string>? SanitizeMoves(List<string>? raw)
{
    if (raw is null || raw.Count < 3 || raw.Count % 2 == 0) return null;
    var cleaned = raw.Select(m => (m ?? "").Trim()).Where(m => m.Length > 0).ToList();
    if (cleaned.Count != raw.Count) return null;
    if (cleaned.Distinct(StringComparer.OrdinalIgnoreCase).Count() != cleaned.Count) return null;
    return cleaned;
}

static string ComputeHmacSha256(string keyHex, string message)
{
    var keyBytes = Encoding.UTF8.GetBytes(keyHex);
    var msgBytes = Encoding.UTF8.GetBytes(message);
    using var hmac = new HMACSHA256(keyBytes);
    return Convert.ToHexString(hmac.ComputeHash(msgBytes)).ToLowerInvariant();
}

static bool Beats(int a, int b, int n)
{
    var k = (n - 1) / 2;
    var diff = (a - b + n) % n;
    return diff >= 1 && diff <= k;
}

static List<string> GetWinnersAgainst(int targetIdx, List<string> moves)
{
    var res = new List<string>();
    for (int i = 0; i < moves.Count; i++)
        if (Beats(i, targetIdx, moves.Count)) res.Add(moves[i]);
    return res;
}

static List<string> GetLosersAgainst(int targetIdx, List<string> moves)
{
    var res = new List<string>();
    for (int i = 0; i < moves.Count; i++)
        if (Beats(targetIdx, i, moves.Count)) res.Add(moves[i]);
    return res;
}

static string AnswerQuestion(string q, List<string> moves)
{
    var lower = q.ToLowerInvariant();
    var n = moves.Count;
    var k = (n - 1) / 2;

    // Match mentioned moves (longest names first to avoid partial clashes)
    var mentioned = moves
        .Select((name, idx) => new { name, idx })
        .OrderByDescending(m => m.name.Length)
        .Where(m => Regex.IsMatch(lower, $@"\b{Regex.Escape(m.name.ToLowerInvariant())}\b"))
        .OrderBy(m => lower.IndexOf(m.name.ToLowerInvariant(), StringComparison.Ordinal))
        .ToList();

    // HMAC / fairness questions
    if (lower.Contains("hmac") || lower.Contains("fair") || lower.Contains("cheat") || lower.Contains("verify"))
    {
        return "Before you pick a move, the server secretly chooses its move, generates a random 256-bit key, and shows you HMAC-SHA256(key, move). " +
               "After you play, it reveals the secret key and its move. Click 'Verify HMAC' to recompute it in your browser and prove it didn't change!";
    }

    // Strategy questions
    if (lower.Contains("strateg") || lower.Contains("best move") || lower.Contains("bets") || lower.Contains("how to win") || lower.Contains("tip"))
    {
        return $"Because this is a symmetric, nontransitive game with {n} moves, every move beats {k} others, loses to {k} others, and draws against itself. " +
               $"The game-theoretically optimal strategy (Nash equilibrium) against a random opponent is to pick uniformly at random (1/{n} chance each)—no single move has an edge!";
    }

    // Direct comparison: "Does X beat Y?"
    if (mentioned.Count >= 2 && (lower.Contains("beat") || lower.Contains("win") || lower.Contains("defeat") || lower.Contains("lose")))
    {
        var a = mentioned[0];
        var b = mentioned[1];
        if (a.idx == b.idx)
            return $"{a.name} draws against itself.";
        if (Beats(a.idx, b.idx, n))
            return $"Yes! {a.name} beats {b.name}.";
        return $"No — {b.name} beats {a.name}.";
    }

    // Single move queries: "What beats X?" / "What does X beat?"
    if (mentioned.Count == 1)
    {
        var m = mentioned[0];
        var winners = GetWinnersAgainst(m.idx, moves);
        var losers = GetLosersAgainst(m.idx, moves);

        bool askingWhatBeatsIt = lower.Contains("against") || lower.Contains("beats " + m.name.ToLowerInvariant()) ||
                                 lower.Contains("win against") || lower.Contains("wins against") || lower.Contains("defeats " + m.name.ToLowerInvariant());
        bool askingWhatItBeats = lower.Contains(m.name.ToLowerInvariant() + " beat") || lower.Contains(m.name.ToLowerInvariant() + " win") ||
                                 lower.Contains("lose to " + m.name.ToLowerInvariant());

        if (askingWhatBeatsIt && !askingWhatItBeats)
            return $"Moves that beat {m.name}: {string.Join(", ", winners)}.";
        if (askingWhatItBeats && !askingWhatBeatsIt)
            return $"{m.name} beats: {string.Join(" → ", (IEnumerable<string>)moves)}.";

        return $"For {m.name}:\n• Beats: {string.Join(", ", losers)}\n• Loses to: {string.Join(", ", winners)}\n• Draws against: {m.name}";
    }

    // Rules / general fallback
    return $"Current moves ({n}): {string.Join(" → ", moves)}. Each move beats the previous {k} move(s) (wrapping around) and loses to the next {k}. " +
           "Try asking: \"What move wins against " + moves[0] + "?\", \"Does " + moves[1] + " beat " + moves[0] + "?\", or \"What is the best strategy?\"";
}

record RoundSecret(int ComputerIndex, string ComputerMove, string KeyHex, string HmacHex, List<string> Moves);
record NewRoundRequest(List<string>? Moves);
record PlayRequest(string RoundId, int PlayerIndex);
record AskRequest(string? Question, List<string>? Moves);
