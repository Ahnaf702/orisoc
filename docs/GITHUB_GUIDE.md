# Upload the project to GitHub

From the zip file to a private repository with automatic checks. It takes about ten minutes.

- [1. Prepare your computer](#1-prepare-your-computer)
- [2. Unpack and look](#2-unpack-and-look)
- [3. Make sure that no secret is inside](#3-make-sure-that-no-secret-is-inside)
- [4. Create the repository and upload](#4-create-the-repository-and-upload)
- [5. Check the result](#5-check-the-result)
- [6. Protect the repository](#6-protect-the-repository)
- [7. Create a release](#7-create-a-release)
- [Work on it later](#work-on-it-later)
- [Use the private repository on a server](#use-the-private-repository-on-a-server)
- [If something goes wrong](#if-something-goes-wrong)

The examples use the account `Ahnaf702` and the name `orisoc`. Replace them if yours differ.

## 1. Prepare your computer

You need [Git](https://git-scm.com/downloads), and for the short way the
[GitHub CLI](https://cli.github.com). On Ubuntu: `sudo apt install git gh unzip`. On Windows, use
"Git Bash" for all commands here.

Tell Git who you are, once per computer. This name and address will be visible in your commits:

```sh
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
```

To keep your address private, use the `...@users.noreply.github.com` address from GitHub, Settings, Emails.

## 2. Unpack and look

```sh
unzip orisoc.zip
cd orisoc
git status          # On branch main, nothing to commit, working tree clean
git log --oneline | head
```

The folder is already a Git repository with its history. The commits were made by "Claude". **To start with one
commit of your own instead:**

```sh
rm -rf .git
git init -b main
git add .
git commit -m "OriSOC 0.7.0"
```

On Windows, first run `git config --global core.autocrlf input`, or the shell scripts stop working on Linux.

## 3. Make sure that no secret is inside

Git ignores `.env`, certificates, `vault.yml`, `local.yml`, and everything in `secrets/`, `import/`,
`plugins/`, `models/` and `backups/`. Check it before the first upload, and whenever you added files:

```sh
git ls-files | grep -E '(^|/)(\.env|vault\.yml|local\.yml)$|\.(pem|key|crt|p12|gpg)$' ; echo "nothing above: good"
docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:latest git /repo      # optional, also reads the history
```

`.env.example` belongs into the repository. It only holds placeholders and the public demo password.

**A secret that was uploaded once is no longer secret**, also after you delete it, and also in a private
repository. Replace it at its source.

## 4. Create the repository and upload

**The short way, with the GitHub CLI:**

```sh
gh auth login --scopes workflow          # choose GitHub.com, HTTPS, and the browser
gh repo create Ahnaf702/orisoc --private --source=. --remote=origin --push
```

`workflow` is needed because the project contains a pipeline in `.github/workflows`.

**The way without the CLI:**

1. Open <https://github.com/new>. Owner `Ahnaf702`, name `orisoc`, visibility **Private**. Do not add a README,
   a .gitignore or a license, because the project has them. Select Create repository.
2. Create a key for your computer, if you have none, and add the public part under GitHub, Settings, SSH and
   GPG keys:

   ```sh
   ssh-keygen -t ed25519 -C "you@example.com"
   cat ~/.ssh/id_ed25519.pub
   ssh -T git@github.com                 # "Hi Ahnaf702!"
   ```

3. Upload:

   ```sh
   git remote add origin git@github.com:Ahnaf702/orisoc.git
   git push -u origin main
   ```

**In the browser alone** is not a good way: the upload page takes 100 files at a time, and loses the history and
the right to execute the scripts.

## 5. Check the result

```sh
gh repo view --json nameWithOwner,visibility         # "PRIVATE"
gh run watch                                         # the pipeline that the upload started
```

Or open the repository: it says "Private" next to its name, and the pipeline is under Actions. It checks code,
types, tests, rules, playbooks and dependencies, and starts the whole platform once. It takes about 20 minutes
and uses the free minutes of your account in a private repository. **This pipeline was never run on GitHub
before your upload**; its steps were run by hand. If a step fails, open it and read the last lines.

## 6. Protect the repository

Under Settings:

| Where | What |
|---|---|
| General | Description: "OriSOC — AI-Powered Security Operations Center. Self-hosted SOC and SIEM on ClickHouse." Topics: `siem`, `soc`, `security`, `clickhouse` |
| Collaborators | Only people who need it |
| Rules, or Branches | For `main`: require a pull request and the checks `backend`, `frontend`, `deployment` and `compose`. In a private repository this needs GitHub Pro or Team. |
| Advanced Security | Turn on Dependabot alerts |
| Your account, Password and authentication | Two-factor authentication |

The pipeline needs no secrets. **Never put the settings of your real server into the repository**, also not
encrypted: keep `local.yml`, `vault.yml` and your inventory on the computer that runs Ansible.

Before you ever make it public, read the [license](../LICENSE), look through the whole history for names and
addresses of your company or customers, and think about whether attackers should know your rules.

## 7. Create a release

```sh
git tag -a v0.7.0 -m "OriSOC 0.7.0"
git push origin v0.7.0
gh release create v0.7.0 --title "OriSOC 0.7.0" --notes-file CHANGELOG.md
```

A release gives your servers a fixed version: `git clone --branch v0.7.0 ...`.

## Work on it later

```sh
git switch -c better-ssh-rule            # a branch for each change
# change something, run the checks of CONTRIBUTING.md
git add -p && git commit -m "Ignore the backup server in the SSH rule"
git push -u origin better-ssh-rule
gh pr create --fill                      # merge it when the checks are green
git switch main && git pull
```

## Use the private repository on a server

A server should only be able to read this one repository. On the server:

```sh
sudo -u "$USER" ssh-keygen -t ed25519 -f ~/.ssh/orisoc -N ""
cat ~/.ssh/orisoc.pub
```

Add this key under the repository's Settings, Deploy keys, without write access. Then:

```sh
GIT_SSH_COMMAND="ssh -i ~/.ssh/orisoc" git clone git@github.com:Ahnaf702/orisoc.git ~/orisoc
git -C ~/orisoc config core.sshCommand "ssh -i ~/.ssh/orisoc"      # so that git pull works too
```

Go on with the [quick start](QUICKSTART.md#2-set-the-domain-and-the-administrator).

## If something goes wrong

| Message | What to do |
|---|---|
| You uploaded the version with the old name before | `gh repo rename orisoc --repo Ahnaf702/vigitara`, then push into it. The histories fit together, when you did not replace them. |
| `remote origin already exists` | `git remote set-url origin git@github.com:Ahnaf702/orisoc.git` |
| `refusing to allow an OAuth App to create or update workflow` | `gh auth refresh --scopes workflow`, then push again |
| `Permission denied (publickey)` | The key is not in your GitHub account, or belongs to another one: `ssh -T git@github.com` |
| `Updates were rejected` / `fetch first` | The repository on GitHub is not empty. If it only holds an automatic README: `git pull --rebase origin main --allow-unrelated-histories`, then push. |
| `src refspec main does not match any` | There is no commit yet, or the branch has another name: `git branch -M main` |
| Scripts say `Permission denied` on Linux | `git update-index --chmod=+x scripts/*.sh ansible/install.sh`, then commit |
