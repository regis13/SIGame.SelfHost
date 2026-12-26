using Microsoft.AspNetCore.SignalR;

namespace SelfHost;

public sealed class LobbyHub(GameRegistry games, PublicOrigins origins) : Hub
{
    public static string Group(Uri origin) => "lobby:" + origin.Authority;

    public override async Task OnConnectedAsync()
    {
        await Groups.AddToGroupAsync(Context.ConnectionId, Group(origins.For(Context.GetHttpContext())));
        await base.OnConnectedAsync();
    }

    public GamesSlice GetGamesSlice(int fromId) => games.Slice(fromId, origins.For(Context.GetHttpContext()));
}

public sealed class HostHub(GameRegistry games, PublicOrigins origins) : Hub
{
    private const string RoomKey = "room";
    public GameInfo? TryGetGameInfo(int gameId) => games.Find(gameId) is { IsPrivate: false } room
        ? origins.ToClient(room.Info, origins.For(Context.GetHttpContext())) : null;

    public async Task<string> JoinGame2(JoinRequest request)
    {
        var room = games.Find(request.GameId);
        if (room is null) return "GameNotFound";
        if (Context.Items.TryGetValue(RoomKey, out var old) && !ReferenceEquals(old, room))
            return "CommonJoinError";
        var result = await room.JoinAsync(Context.ConnectionId, request, origins.For(Context.GetHttpContext()));
        if (result == "Success") Context.Items[RoomKey] = room;
        return result;
    }

    public Task SendMessage(IncomingMessage message) => Context.Items.TryGetValue(RoomKey, out var room)
        ? ((GameRoom)room!).SendAsync(Context.ConnectionId, message)
        : throw new HubException("Join a game first");

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        if (Context.Items.TryGetValue(RoomKey, out var room)) await ((GameRoom)room!).LeaveAsync(Context.ConnectionId);
        await base.OnDisconnectedAsync(exception);
    }
}
