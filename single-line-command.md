# Command

```
cd $(mktemp -d) && echo '{"name":"test","private":true}' > package.json && nono run --allow . --allow /tmp --allow ~/.npm --read /opt/homebrew --read /usr --read /private --read-file ~/.gitconfig --read-file ~/.npmrc --allow-cwd --allow-domain registry.npmjs.org --allow-command npm -- npm install @maverick-doan/ddd-brisbane-demo-package@0.3.0
```
