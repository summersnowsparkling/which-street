# 这是哪条街 Which Street

A street photo guessing game. Take a photo on a walk, and other people guess the street and city.

- `index.html` is the whole game.
- `database/schema.sql` sets up the Supabase project behind it. Answers stay in the database until a player has finished guessing.

The two keys in `index.html` are Supabase's public browser keys. They only allow what `schema.sql` permits.
