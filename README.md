# WHAT

A properly licensed, open source client for tunneling into GCP cloud
VMs

# HOW

Get a credential,

     $ go run  ./ login --gcloud
     Warning: using gcloud's OAuth client. Google may disable this client ID
     for non-gcloud use at any time; prefer your own Desktop app client.
     Open this URL in a browser to log in:

       https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=32555940559.apps.googleusercontent.com&code_challenge=se0Qr9f9Q2qB9FIUqz_40FUKxtfe5GkoVWqCf_6Tfzk&code_challenge_method=S256&prompt=consent&redirect_uri=http%3A%2F%2F127.0.0.1%3A34689%2F&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform&state=c46db502b07b426c18c8227a75d27e69

     Credentials saved to /home/hanwen/.config/iapssh/credentials.json

Then login

     $ go run ./  ssh  -project $PROJECT -zone $ZONE   $USER@$HOSTNAME
     Welcome to Ubuntu 26.04.1 LTS (GNU/Linux 7.0.0-1016-gcp x86_64)

# WHO

Claude Opus 5.5

# WHOM

For the software licensing purists.

# LICENSE

Apache 2 License 