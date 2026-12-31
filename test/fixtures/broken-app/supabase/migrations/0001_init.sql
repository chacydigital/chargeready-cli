CREATE TABLE orders (id uuid primary key, user_id uuid, total int);

CREATE TABLE profiles (id uuid primary key, user_id uuid, bio text);
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "all" ON profiles FOR ALL USING (true);

CREATE FUNCTION get_user_orders(p_user_id uuid)
RETURNS SETOF orders
LANGUAGE sql
SECURITY DEFINER
AS $$
  SELECT * FROM orders WHERE user_id = p_user_id;
$$;
