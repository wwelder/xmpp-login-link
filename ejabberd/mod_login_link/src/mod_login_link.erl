%%%----------------------------------------------------------------------
%%% File    : mod_login_link.erl
%%% Purpose : Login Links (urn:xmpp:login-link:0): one-time login tokens
%%%           in xmpp: URIs, minted through an ad-hoc command.
%%%
%%% Copyright (C) 2026 Baseco.
%%% SPDX-License-Identifier: GPL-2.0-or-later
%%%
%%% This program is free software; you can redistribute it and/or modify
%%% it under the terms of the GNU General Public License as published by
%%% the Free Software Foundation; either version 2 of the License, or
%%% (at your option) any later version.
%%%
%%% Tokens are random (256 bits), stored only as SHA-256 hashes in a RAM
%%% table, bound to one account, valid for at most five minutes and
%%% accepted once. ejabberd_auth_login_link checks them at SASL time;
%%% mod_auth_fast then gives the new device its own FAST token.
%%%----------------------------------------------------------------------
-module(mod_login_link).
-behaviour(gen_mod).

-export([start/2, stop/1, reload/3, depends/2,
         mod_options/1, mod_opt_type/1, mod_doc/0]).
%% Hooks
-export([adhoc_local_items/4, adhoc_local_commands/4,
         disco_local_features/5, disco_local_identity/5,
         revoke_user_tokens/2]).
%% API (used by ejabberd_auth_login_link and by tests)
-export([create/2, consume/3, uri/3]).

-include_lib("xmpp/include/xmpp.hrl").
-include("logger.hrl").
-include("translate.hrl").

-define(NS_LOGIN_LINK, <<"urn:xmpp:login-link:0">>).
-define(NODE_CREATE, <<"urn:xmpp:login-link:0#create">>).
-define(MAX_LIFETIME_S, 300).
-define(TOKEN_BYTES, 32).

-record(login_link_token, {hash = <<>> :: binary(),
                           us = {<<>>, <<>>} :: {binary(), binary()},
                           expires = 0 :: integer(),
                           created = 0 :: integer()}).  % strictly increasing, orders tokens for max_tokens

%%%===================================================================
%%% gen_mod
%%%===================================================================
start(_Host, _Opts) ->
    ejabberd_mnesia:create(?MODULE, login_link_token,
                           [{ram_copies, [node()]},
                            {attributes, record_info(fields, login_link_token)},
                            {index, [us]}]),
    {ok, [{hook, adhoc_local_items, adhoc_local_items, 50},
          {hook, adhoc_local_commands, adhoc_local_commands, 50},
          {hook, disco_local_features, disco_local_features, 50},
          {hook, disco_local_identity, disco_local_identity, 50},
          {hook, set_password, revoke_user_tokens, 50},
          {hook, sm_kick_user, revoke_user_tokens, 50},
          {hook, remove_user, revoke_user_tokens, 50}]}.

stop(_Host) ->
    ok.

reload(_Host, _NewOpts, _OldOpts) ->
    ok.

depends(_Host, _Opts) ->
    %% FAST is how a device keeps signing in after its one-time token;
    %% the specification requires it.
    [{mod_adhoc, hard}, {mod_auth_fast, hard}].

mod_opt_type(token_lifetime) ->
    econf:timeout(second);
mod_opt_type(max_tokens) ->
    econf:pos_int();
mod_opt_type(access) ->
    econf:acl();
mod_opt_type(notify_sessions) ->
    econf:bool().

mod_options(_Host) ->
    [{token_lifetime, ?MAX_LIFETIME_S * 1000},
     {max_tokens, 3},
     {access, local},
     {notify_sessions, true}].

mod_doc() ->
    #{desc =>
          [?T("Login Links (urn:xmpp:login-link:0): a signed-in user runs the "
              "ad-hoc command 'urn:xmpp:login-link:0#create' and gets an "
              "'xmpp:user@host?login;token=...' URI, usually shown as a QR "
              "code. Another device signs in once with that token as its "
              "SASL PLAIN password, ideally over SASL2 together with a FAST "
              "token request. Requires 'login_link' in 'auth_method' "
              "(ejabberd_auth_login_link)."),
           ?T("Because 'login_link' is an external auth backend, also set "
              "'auth_stored_password_types' (for example "
              "'[scram_sha256, scram_sha1]'); without it ejabberd stops "
              "offering SCRAM once any external backend is listed."),
           ?T("For the same reason set 'auth_external_user_exists_check: "
              "false'. Otherwise ejabberd answers 'does this user exist' "
              "from mod_last data when the real backend says no, so an "
              "account deleted while online keeps existing: its offline "
              "messages are stored and its name cannot be registered again.")],
      opts =>
          [{token_lifetime,
            #{value => "timeout()",
              desc => ?T("How long a token is valid. Capped at 5 minutes. "
                         "The default is 5 minutes.")}},
           {max_tokens,
            #{value => "pos_integer()",
              desc => ?T("Unused tokens kept per account; creating one more "
                         "drops the oldest. The default is 3.")}},
           {access,
            #{value => ?T("AccessName"),
              desc => ?T("Who may create login links. The default is 'local'.")}},
           {notify_sessions,
            #{value => "true | false",
              desc => ?T("Tell the account's other sessions, with a headline "
                         "message, when a device signs in with a login link. "
                         "The default is 'true'.")}}],
      example =>
          ["auth_method: [login_link, mnesia]",
           "auth_stored_password_types: [scram_sha256, scram_sha1]",
           "auth_external_user_exists_check: false",
           "",
           "modules:",
           "  mod_adhoc: {}",
           "  mod_auth_fast: {}",
           "  mod_login_link:",
           "    token_lifetime: 2 minutes"]}.

%%%===================================================================
%%% API
%%%===================================================================

%% Mint a token for an account that exists in the real auth backend and is
%% not banned. Returns {ok, Token, ExpiresAt (unix seconds)}.
%%
%% The check matters for callers other than the ad-hoc command (a portal):
%% an external auth backend makes ejabberd open a session for any name it
%% accepts, so a token minted for a name with no account would sign in a
%% user that does not exist. Fails closed when the backend cannot answer.
-spec create(binary(), binary()) -> {ok, binary(), integer()} | {error, unknown_user | banned}.
create(User, Server) ->
    LUser = jid:nodeprep(User),
    LServer = jid:nameprep(Server),
    case account_status(LUser, LServer) of
        ok -> mint(LUser, LServer);
        {error, _} = Err -> Err
    end.

account_status(LUser, LServer) ->
    case ejabberd_auth:user_exists_in_other_modules(ejabberd_auth_login_link, LUser, LServer) of
        true ->
            case catch mod_admin_extra:get_ban_details(LUser, LServer) of
                [] -> ok;
                _ -> {error, banned}
            end;
        _ ->
            {error, unknown_user}
    end.

mint(LUser, LServer) ->
    Now = erlang:system_time(second),
    Lifetime = min(?MAX_LIFETIME_S,
                   max(1, gen_mod:get_module_opt(LServer, ?MODULE, token_lifetime) div 1000)),
    Max = gen_mod:get_module_opt(LServer, ?MODULE, max_tokens),
    Token = base64url(crypto:strong_rand_bytes(?TOKEN_BYTES)),
    Rec = #login_link_token{hash = hash(Token), us = {LUser, LServer},
                            expires = Now + Lifetime,
                            created = erlang:unique_integer([monotonic])},
    F = fun() ->
                Live = [R || R <- mnesia:index_read(login_link_token, {LUser, LServer},
                                                    #login_link_token.us),
                             R#login_link_token.expires > Now],
                Expired = [R || R <- mnesia:index_read(login_link_token, {LUser, LServer},
                                                       #login_link_token.us),
                                R#login_link_token.expires =< Now],
                Sorted = lists:keysort(#login_link_token.created, Live),
                Drop = lists:sublist(Sorted, max(0, length(Sorted) - Max + 1)),
                [mnesia:delete_object(R) || R <- Expired ++ Drop],
                mnesia:write(Rec)
        end,
    {atomic, ok} = mnesia:transaction(F),
    {ok, Token, Now + Lifetime}.

%% Accept a token once. Called from ejabberd_auth_login_link during SASL.
-spec consume(binary(), binary(), binary()) -> boolean().
consume(_User, _Server, <<>>) ->
    false;
consume(User, Server, Token) ->
    LUser = jid:nodeprep(User),
    LServer = jid:nameprep(Server),
    Hash = hash(Token),
    Now = erlang:system_time(second),
    F = fun() ->
                case mnesia:read(login_link_token, Hash, write) of
                    [#login_link_token{us = {LUser, LServer}, expires = Exp} = R]
                      when Exp > Now ->
                        mnesia:delete_object(R),
                        true;
                    [#login_link_token{expires = Exp} = R] when Exp =< Now ->
                        mnesia:delete_object(R),
                        false;
                    _ ->
                        false
                end
        end,
    case catch mnesia:transaction(F) of
        {atomic, true} ->
            ?INFO_MSG("Login link used for ~ts@~ts", [LUser, LServer]),
            maybe_notify(LUser, LServer),
            true;
        {atomic, false} ->
            false;
        Other ->
            ?WARNING_MSG("Login link check failed for ~ts@~ts: ~p",
                         [LUser, LServer, Other]),
            false
    end.

%% xmpp:<node>@<domain>?login;token=<token> (RFC 5122 / XEP-0147). Both
%% parts are percent-encoded UTF-8; an ASCII domain is left as it is.
-spec uri(binary(), binary(), binary()) -> binary().
uri(User, Server, Token) ->
    <<"xmpp:", (pct(User))/binary, "@", (pct(Server))/binary,
      "?login;token=", Token/binary>>.

%%%===================================================================
%%% Hooks
%%%===================================================================
adhoc_local_items(Acc, #jid{luser = LUser, lserver = LServer} = From,
                  #jid{lserver = LServer, server = Server}, Lang)
  when LUser /= <<>> ->
    case allowed(LServer, From) of
        true ->
            Item = #disco_item{jid = jid:make(Server), node = ?NODE_CREATE,
                               name = translate:translate(Lang, ?T("Create a login link"))},
            case Acc of
                {result, Items} -> {result, Items ++ [Item]};
                _ -> {result, [Item]}
            end;
        false ->
            Acc
    end;
adhoc_local_items(Acc, _From, _To, _Lang) ->
    Acc.

adhoc_local_commands(_Acc, #jid{luser = LUser, lserver = LServer} = From,
                     #jid{lserver = LServer},
                     #adhoc_command{node = ?NODE_CREATE, action = Action,
                                    sid = SID, lang = Lang})
  when LUser /= <<>>, (Action == execute) or (Action == complete) ->
    case allowed(LServer, From) of
        true ->
            command_result(create(LUser, LServer), LUser, LServer, SID, Lang);
        false ->
            {error, xmpp:err_forbidden(?T("Access denied by service policy"), Lang)}
    end;
adhoc_local_commands(_Acc, _From, _To,
                     #adhoc_command{node = ?NODE_CREATE, action = cancel, sid = SID}) ->
    {stop, #adhoc_command{status = canceled, node = ?NODE_CREATE, sid = SID}};
adhoc_local_commands(_Acc, _From, _To,
                     #adhoc_command{node = ?NODE_CREATE, lang = Lang}) ->
    {error, xmpp:err_forbidden(?T("Only a local account can create its own login link"), Lang)};
adhoc_local_commands(Acc, _From, _To, _Command) ->
    Acc.

command_result({ok, Token, Expires}, LUser, LServer, SID, Lang) ->
    XData = #xdata{type = result,
                   title = translate:translate(Lang, ?T("Login link")),
                   fields = [#xdata_field{var = <<"FORM_TYPE">>, type = hidden,
                                          values = [?NS_LOGIN_LINK]},
                             #xdata_field{var = <<"uri">>, type = 'text-single',
                                          label = translate:translate(Lang, ?T("Login link")),
                                          values = [uri(LUser, LServer, Token)]},
                             #xdata_field{var = <<"expire">>, type = 'text-single',
                                          label = translate:translate(Lang, ?T("Valid until")),
                                          values = [datetime(Expires)]}]},
    {stop, #adhoc_command{status = completed, node = ?NODE_CREATE,
                          sid = SID, xdata = XData}};
command_result({error, _}, _LUser, _LServer, _SID, Lang) ->
    {error, xmpp:err_forbidden(?T("Access denied by service policy"), Lang)}.

disco_local_features(Acc, _From, _To, <<>>, _Lang) ->
    case Acc of
        {result, Features} -> {result, Features ++ [?NS_LOGIN_LINK]};
        empty -> {result, [?NS_LOGIN_LINK]};
        _ -> Acc
    end;
disco_local_features(Acc, From, #jid{lserver = LServer}, ?NODE_CREATE, _Lang) ->
    case allowed(LServer, From) of
        true -> {result, [?NS_COMMANDS]};
        false -> Acc
    end;
disco_local_features(Acc, _From, _To, _Node, _Lang) ->
    Acc.

disco_local_identity(_Acc, _From, _To, ?NODE_CREATE, Lang) ->
    [#identity{category = <<"automation">>, type = <<"command-node">>,
               name = translate:translate(Lang, ?T("Create a login link"))}];
disco_local_identity(Acc, _From, _To, _Node, _Lang) ->
    Acc.

%% A password change, a kick or account removal voids every unused token.
-spec revoke_user_tokens(binary(), binary()) -> ok.
revoke_user_tokens(User, Server) ->
    US = {jid:nodeprep(User), jid:nameprep(Server)},
    F = fun() ->
                [mnesia:delete_object(R)
                 || R <- mnesia:index_read(login_link_token, US, #login_link_token.us)],
                ok
        end,
    _ = mnesia:transaction(F),
    ok.

%%%===================================================================
%%% Internal
%%%===================================================================
allowed(LServer, From) ->
    Access = gen_mod:get_module_opt(LServer, ?MODULE, access),
    acl:match_rule(LServer, Access, From) == allow.

maybe_notify(LUser, LServer) ->
    case gen_mod:get_module_opt(LServer, ?MODULE, notify_sessions) of
        true ->
            From = jid:make(LServer),
            Body = <<"A new device signed in to your account with a login link. "
                     "If this was not you, change your password.">>,
            lists:foreach(
              fun(Resource) ->
                      ejabberd_router:route(
                        #message{type = headline, from = From,
                                 to = jid:make(LUser, LServer, Resource),
                                 body = [#text{data = Body}]})
              end, ejabberd_sm:get_user_resources(LUser, LServer));
        false ->
            ok
    end.

hash(Token) ->
    crypto:hash(sha256, Token).

base64url(Bin) ->
    << <<(urlsafe(C))>> || <<C>> <= base64:encode(Bin), C /= $= >>.

urlsafe($+) -> $-;
urlsafe($/) -> $_;
urlsafe(C) -> C.

%% Percent-encode everything but RFC 3986 unreserved characters.
pct(Bin) ->
    << <<(pct_char(C))/binary>> || <<C>> <= Bin >>.

pct_char(C) when C >= $a, C =< $z; C >= $A, C =< $Z; C >= $0, C =< $9;
                 C == $-; C == $.; C == $_; C == $~ ->
    <<C>>;
pct_char(C) ->
    list_to_binary(io_lib:format("%~2.16.0B", [C])).

datetime(Unix) ->
    list_to_binary(calendar:system_time_to_rfc3339(Unix, [{offset, "Z"}])).
