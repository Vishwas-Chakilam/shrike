---
name: rails-review
description: Ruby on Rails specifics
agents: [verification, threat_modeling, functional]
frameworks: [Ruby on Rails]
---
- Find records through their owner, as in `current_user.orders.find(params[:id])`. `Order.find` alone checks nothing.
- `skip_before_action` can open a route that the parent controller protects. Compare its `only` and `except` lists with the
  actions that exist.
- `permit!` accepts every field. Listed fields should not include roles, owners or balances.
- Views escape text. `raw`, `html_safe` and `<%==` switch that off.
- `where("name = '#{name}'")` is injectable; `where(name: name)` and `where("name = ?", name)` are not. `order` and `pluck` with
  text from the request need a list of allowed columns.
- `protect_from_forgery with: :null_session` suits token APIs, not pages that use the session.
- `redirect_to params[:url]` needs a check of the host.
- Expect 404 for a missing record in production, 400 for a missing required parameter, and 422 for a failed CSRF check.
- Loops over associations without `includes` cause one query per row.
