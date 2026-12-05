%%%----------------------------------------------------------------------
%%% File    : ejabberd_auth_login_link.erl
%%% Purpose : Auth backend that accepts a Login Links one-time token as
%%%           the password (SASL PLAIN, over SASL2 or RFC 6120 SASL).
%%%
%%% Copyright (C) 2026 Baseco.
%%% SPDX-License-Identifier: GPL-2.0-or-later
%%%
%%% List it before the account's real backend:
%%%     auth_method: [login_link, mnesia]
%%% It stores no passwords and registers no users; it only answers
%%% check_password/4, and only with a token minted by mod_login_link.
%%%----------------------------------------------------------------------
-module(ejabberd_auth_login_link).
-behaviour(ejabberd_auth).

-export([start/1, stop/1, check_password/4, store_type/1,
         plain_password_required/1, user_exists/2, use_cache/1]).

start(_Host) -> ok.

stop(_Host) -> ok.

%% Never forces PLAIN on the host; SCRAM keeps working for passwords.
plain_password_required(_Host) -> false.

%% 'external' makes ejabberd_auth call check_password/4 for this backend.
store_type(_Host) -> external.

use_cache(_Host) -> false.

%% Accounts live in the real backend.
user_exists(_User, _Server) -> {nocache, false}.

check_password(User, AuthzId, Server, Token) ->
    if
        AuthzId /= <<>> andalso AuthzId /= User ->
            {nocache, false};
        true ->
            {nocache, (catch mod_login_link:consume(User, Server, Token)) == true}
    end.
