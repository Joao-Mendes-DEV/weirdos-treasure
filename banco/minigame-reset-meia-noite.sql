-- =====================================================================
-- Minigame diário: reset todo dia à meia-noite (horário de Brasília).
-- Rodar UMA vez no SQL Editor do Supabase, ANTES de publicar o site novo.
-- Não apaga nada: só cria uma função nova. A antiga continua existindo.
-- =====================================================================

begin;

-- Inicia uma partida se o usuário ainda não começou nenhuma desde p_since
-- (o servidor manda a meia-noite de hoje no horário de Brasília).
-- Trava por usuário: dois cliques ao mesmo tempo não criam duas partidas.
create or replace function public.start_daily_word_game_since(
    p_twitch_id text,
    p_word text,
    p_since timestamptz
)
returns uuid
language plpgsql
set search_path to 'public'
as $function$
declare
    v_id uuid;
begin
    if p_twitch_id is null or btrim(p_twitch_id) = '' then
        raise exception 'Usuário inválido.';
    end if;

    if p_since is null or p_since > now() or p_since < now() - interval '2 days' then
        raise exception 'Início do dia inválido.';
    end if;

    perform pg_advisory_xact_lock(hashtext('daily_word_game:' || p_twitch_id));

    if exists (
        select 1
        from public.daily_word_games
        where twitch_id = p_twitch_id
          and started_at >= p_since
    ) then
        raise exception 'COOLDOWN';
    end if;

    -- Partida antiga que ficou aberta é encerrada sem pontos
    update public.daily_word_games
    set status = 'abandoned', finished_at = now()
    where twitch_id = p_twitch_id
      and status = 'playing';

    insert into public.daily_word_games (twitch_id, word)
    values (p_twitch_id, p_word)
    returning id into v_id;

    return v_id;
end;
$function$;

-- Só o servidor (service_role) acessa
revoke execute on function public.start_daily_word_game_since(text, text, timestamptz) from public, anon, authenticated;
grant execute on function public.start_daily_word_game_since(text, text, timestamptz) to service_role;

commit;
