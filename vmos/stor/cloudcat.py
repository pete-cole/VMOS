"""The catalog of cloud storage services the Storage page can connect, part 1: the big clouds, cloud file systems and S3-compatible services. (Part 2 is cloudcat2.py.)

Each platform is one entry with everything the wizard shows for it:
  fields    what Yado One needs from the person (the form), and where in the cloud each value is found
  cloud     what to do in the cloud service first (numbered steps, with the exact commands where there are any)
  notes     what to know before relying on it (cost, speed, limits)
  native    ways to attach it from inside a machine with the platform's own tool (the generic rclone way is made by cloud.py for every platform that uses rclone)
Nothing here is secret and nothing here talks to the Internet: it is text. cloud.py turns a filled-in form into what the helper needs."""
from __future__ import annotations


def F(key, label, help="", *, kind="text", opt=None, secret=False, obscure=False, required=True, default="", ph="", options=None, suggest=None, transform=None):
    """A form field. `opt` is the rclone setting it fills; `bucket` and `prefix` (no opt) make up the folder that is mounted. kind: text, secret, textarea, select, number."""
    return {"key": key, "label": label, "help": help, "kind": "secret" if secret and kind == "text" else kind, "opt": opt, "secret": secret, "obscure": obscure, "required": required,
            "default": default, "ph": ph, "options": options or [], "suggest": suggest or [], "transform": transform}


def S(title, text, cmd="", link=""):
    return {"title": title, "text": text, "cmd": cmd, "link": link}


def N(os, title, text, cmd=""):
    """A way to attach it from inside a machine without Yado One's help: `os` is linux, windows, macos or any."""
    return {"os": os, "title": title, "text": text, "cmd": cmd}


def P(pid, name, group, blurb, *, kind="rclone", type="s3", const=None, fields=(), cloud=(), notes=(), docs="", cost="", one_of=(), native=(), paste=False, nas=None, tags=()):
    return {"id": pid, "name": name, "group": group, "blurb": blurb, "kind": kind, "type": type, "const": const or {}, "fields": list(fields), "cloud": list(cloud), "notes": list(notes), "docs": docs,
            "cost": cost, "one_of": [list(x) for x in one_of], "native": list(native), "paste": paste, "nas": nas or {}, "tags": list(tags)}


GROUPS = [("clouds", "Big cloud platforms", "Amazon, Microsoft, Google, Oracle, IBM and the large Asian clouds."),
          ("files", "Cloud file systems (NFS and SMB)", "Real network drives in the cloud. They need a private link to this server, or a port that is open."),
          ("s3", "S3-compatible storage services", "Hosting companies and specialists whose object storage works like Amazon S3."),
          ("backup", "Backup and archive storage", "Services built for keeping copies and archives, often cheaper per terabyte."),
          ("protocols", "A server you run yourself", "WebDAV, SFTP, FTP, S3, Swift: your own server, or a hosting company's."),
          ("personal", "Personal and team file sync", "Google Drive, OneDrive, Dropbox and others. They sign in through a web page, so a short step on your own computer comes first.")]

REGIONS_AWS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1", "eu-south-1", "ap-southeast-1", "ap-southeast-2",
               "ap-northeast-1", "ap-northeast-2", "ap-south-1", "sa-east-1", "af-south-1", "me-south-1"]

NOT_A_DISK = "Cloud storage holds files, not a disk: it is slower than a drive in the server and it needs the Internet. Do not put databases or a machine's own system disk on it."
EGRESS = "Downloading from most clouds costs money per gigabyte; uploading is usually free. Look at the price list before sharing a big bucket with many people."


def s3_fields(endpoint=None, region=None, bucket_help="", extra=()):
    f = [F("bucket", "Bucket", bucket_help or "The name of the bucket you made (its name only, not a web address).", ph="my-yado-bucket"),
         F("prefix", "Folder inside it", "Optional. Only this folder is used, which is the safe way to give Yado One a small part of a big bucket.", required=False, ph="shared/photos")]
    if endpoint:
        f.append(F("endpoint", "Endpoint", endpoint[0], opt="endpoint", ph=endpoint[1], default=endpoint[2] if len(endpoint) > 2 else ""))
    if region:
        f.append(F("region", "Region", region[0], opt="region", required=region[3] if len(region) > 3 else False, ph=region[1], default=region[2] if len(region) > 2 else "", suggest=region[4] if len(region) > 4 else []))
    f += [F("access_key_id", "Access key ID", "The first of the two keys the service gave you.", opt="access_key_id", ph="AKIA…"),
          F("secret_access_key", "Secret access key", "The second key. Many services show it once; if you lost it, make a new pair.", opt="secret_access_key", secret=True)]
    return f + list(extra)


CATALOG = [
    # ------------------------------------------------------------------------------------------------------------------------------------------ big clouds
    P("aws-s3", "Amazon S3", "clouds", "The original object storage. Make a bucket and a key that can only use that bucket.", type="s3", const={"provider": "AWS", "env_auth": "false"},
      fields=s3_fields(region=("The region the bucket is in (shown next to it in the S3 console).", "eu-west-1", "", True, REGIONS_AWS)),
      cloud=[S("Make a bucket", "In the AWS console open S3, press Create bucket, give it a name nobody else has used, and choose the region nearest this server. Leave “Block all public access” on.",
               "aws s3 mb s3://my-yado-bucket --region eu-west-1", "https://console.aws.amazon.com/s3/"),
             S("Make a user only for Yado One", "IAM → Users → Create user. Call it yado-one. Do not give it a console password: it only needs keys.", "aws iam create-user --user-name yado-one", "https://console.aws.amazon.com/iam/home#/users"),
             S("Let it use only that bucket", "Open the user → Permissions → Add permissions → Create inline policy → JSON, paste this (change the bucket name), and save. For a read-only connection leave out PutObject and DeleteObject.",
               '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"], "Resource": "arn:aws:s3:::my-yado-bucket"},\n'
               '    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::my-yado-bucket/*"}\n  ]\n}'),
             S("Make the keys", "On the user, Security credentials → Create access key → “Application running outside AWS”. Copy the Access key ID and the Secret access key now: the secret is shown only once.",
               "aws iam create-access-key --user-name yado-one"),
             S("Optional: save money", "Bucket → Management → Lifecycle rules can move old files to cheaper storage classes automatically.")],
      notes=[EGRESS, NOT_A_DISK, "S3 charges for requests too. Listing a folder with many thousands of files many times a day adds up: use a small folder."], docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/",
      cost="About $0.023 per GB-month in the big regions, plus about $0.09 per GB downloaded to the Internet.",
      native=[N("linux", "Mountpoint for Amazon S3 (made by AWS)", "AWS's own tool. It is quick for reading big files and does not support every file operation.",
                "sudo apt install ./mount-s3.deb   # download it from https://docs.aws.amazon.com/AmazonS3/latest/userguide/mountpoint.html\nexport AWS_ACCESS_KEY_ID=<access key id>\nexport AWS_SECRET_ACCESS_KEY=<secret access key>\nmkdir -p ~/s3 && mount-s3 --region <region> <bucket> ~/s3")],
      tags=["s3", "amazon", "aws"]),
    P("azure-blob", "Microsoft Azure Blob Storage", "clouds", "Azure's object storage. Use the account key, or a Shared Access Signature that only reaches one container.", type="azureblob",
      fields=[F("bucket", "Container", "The name of the container (Azure's word for a bucket).", ph="yado"), F("prefix", "Folder inside it", "Optional.", required=False),
              F("account", "Storage account name", "The name of the storage account, in lower case.", opt="account", ph="mystorageaccount"),
              F("key", "Account key", "Storage account → Security + networking → Access keys → key1. Leave empty if you use a SAS URL.", opt="key", secret=True, required=False),
              F("sas_url", "Container SAS URL", "Optional alternative to the key: a link that reaches only one container (see step 3). It ends in a long ?sv=… part.", opt="sas_url", secret=True, required=False)],
      one_of=[("key", "sas_url")],
      cloud=[S("Make a storage account", "Azure portal → Storage accounts → Create. Performance Standard, redundancy LRS (cheapest) or GRS (copied to a second region). Access tier Hot.",
               "az storage account create --name mystorageaccount --resource-group myrg --location westeurope --sku Standard_LRS --kind StorageV2 --allow-blob-public-access false", "https://portal.azure.com/#create/Microsoft.StorageAccount"),
             S("Make a container", "Open the account → Data storage → Containers → Container. Name it, keep Public access level “Private”.", "az storage container create --account-name mystorageaccount --name yado --auth-mode login"),
             S("Either copy the key…", "Account → Security + networking → Access keys → Show → copy key1. This key reaches everything in the account.", "az storage account keys list --account-name mystorageaccount --resource-group myrg --query [0].value -o tsv"),
             S("…or make a SAS that reaches one container only (safer)", "Container → Shared access tokens. Permissions: Read, Add, Create, Write, Delete, List. Set an expiry far enough ahead, protocol HTTPS only. Press Generate and copy the Blob SAS URL. When it expires, make a new one and update the connection.",
               "az storage container generate-sas --account-name mystorageaccount --name yado --permissions racwdl --expiry 2030-01-01T00:00Z --https-only --auth-mode key -o tsv")],
      notes=[EGRESS, NOT_A_DISK, "A SAS URL stops working on the date you chose; put a reminder in your calendar."], docs="https://learn.microsoft.com/azure/storage/blobs/", cost="Hot LRS is about $0.018 per GB-month; downloads to the Internet cost extra.",
      native=[N("linux", "blobfuse2 (made by Microsoft)", "Mounts a container as a folder.", "sudo apt install blobfuse2\nexport AZURE_STORAGE_ACCOUNT=<account>\nexport AZURE_STORAGE_ACCESS_KEY=<account key>\nmkdir -p ~/blob ~/blobcache && blobfuse2 mount ~/blob --tmp-path=$HOME/blobcache --container-name=<container>")],
      tags=["azure", "microsoft", "blob"]),
    P("gcs", "Google Cloud Storage", "clouds", "Google's object storage. A service account with one role on one bucket, and its JSON key file.", type="google cloud storage", const={"bucket_policy_only": "true"},
      fields=[F("bucket", "Bucket", "The bucket's name.", ph="my-yado-bucket"), F("prefix", "Folder inside it", "Optional.", required=False),
              F("service_account_credentials", "Service account key (JSON)", "Open the JSON file you downloaded in step 4 and paste everything in it.", opt="service_account_credentials", kind="textarea", secret=True, transform="json"),
              F("project_number", "Project number", "Optional. Only needed if you want Yado One to list the project's buckets. Dashboard → Project info.", opt="project_number", required=False, ph="123456789012")],
      cloud=[S("Make a bucket", "Console → Cloud Storage → Buckets → Create. Choose a location near this server, class Standard, and “Uniform” access control.", "gcloud storage buckets create gs://my-yado-bucket --location=europe-west1 --uniform-bucket-level-access", "https://console.cloud.google.com/storage"),
             S("Make a service account", "IAM & Admin → Service accounts → Create. Call it yado-one. Skip the optional steps that grant project-wide roles.", "gcloud iam service-accounts create yado-one --display-name 'Yado One'"),
             S("Give it that bucket only", "Open the bucket → Permissions → Grant access. Principal: the service account's email. Role: Storage Object Admin (or Storage Object Viewer for read-only).",
               "gcloud storage buckets add-iam-policy-binding gs://my-yado-bucket --member=serviceAccount:yado-one@PROJECT.iam.gserviceaccount.com --role=roles/storage.objectAdmin"),
             S("Download its key", "Service account → Keys → Add key → Create new key → JSON. A file downloads: open it in a text editor and copy everything.", "gcloud iam service-accounts keys create yado-key.json --iam-account=yado-one@PROJECT.iam.gserviceaccount.com")],
      notes=[EGRESS, NOT_A_DISK, "Keep the JSON file somewhere safe or delete it after pasting: anyone who has it can use the bucket."], docs="https://cloud.google.com/storage/docs", cost="Standard is about $0.020 per GB-month; downloads to the Internet cost extra.",
      native=[N("linux", "gcsfuse (made by Google)", "Mounts a bucket as a folder.", "sudo apt install gcsfuse   # see https://cloud.google.com/storage/docs/gcsfuse-install\nmkdir -p ~/gcs && GOOGLE_APPLICATION_CREDENTIALS=$HOME/yado-key.json gcsfuse <bucket> ~/gcs"),
              N("macos", "gcsfuse", "Needs macFUSE.", "brew install --cask macfuse && brew install gcsfuse\nmkdir -p ~/gcs && GOOGLE_APPLICATION_CREDENTIALS=$HOME/yado-key.json gcsfuse <bucket> ~/gcs")], tags=["google", "gcp", "gcs"]),
    P("oracle-os", "Oracle Cloud Object Storage", "clouds", "Oracle's object storage through its Amazon S3-compatible interface. It has a generous free allowance.", type="s3", const={"provider": "Other", "force_path_style": "true"},
      fields=s3_fields(endpoint=("https://<namespace>.compat.objectstorage.<region>.oraclecloud.com", "https://mytenancy.compat.objectstorage.eu-frankfurt-1.oraclecloud.com"),
                       region=("The region's identifier (Menu → Governance → Regions).", "eu-frankfurt-1", "", True)),
      cloud=[S("Find your namespace", "Profile menu → Tenancy → “Object storage namespace”. It is part of the endpoint.", "oci os ns get", "https://cloud.oracle.com/"),
             S("Make a bucket", "Storage → Object Storage & Archive Storage → Buckets → Create bucket. Standard tier, keep it private. Note which compartment it is in.", "oci os bucket create --compartment-id <ocid> --name my-yado-bucket"),
             S("Make a Customer Secret Key", "Profile menu → My profile → Customer secret keys → Generate secret key. Copy the secret now (it is shown once). The Access key appears in the list afterwards.", "oci iam customer-secret-key create --user-id <user ocid> --display-name yado-one"),
             S("Build the endpoint", "https://NAMESPACE.compat.objectstorage.REGION.oraclecloud.com. For example https://mytenancy.compat.objectstorage.eu-frankfurt-1.oraclecloud.com.")],
      notes=["The key belongs to a user, and reaches whatever that user may reach. Make a separate user and a policy limited to this bucket if the tenancy holds other things.", NOT_A_DISK], docs="https://docs.oracle.com/iaas/Content/Object/Tasks/s3compatibleapi.htm",
      cost="The Always Free allowance includes 20 GB of Standard storage; after that about $0.026 per GB-month.", tags=["oracle", "oci"]),
    P("ibm-cos", "IBM Cloud Object Storage", "clouds", "IBM's object storage. It needs a service credential with HMAC keys (the Amazon-style pair).", type="s3", const={"provider": "IBMCOS"},
      fields=s3_fields(endpoint=("The public endpoint of the bucket's region (Bucket → Configuration → Endpoints).", "s3.eu-de.cloud-object-storage.appdomain.cloud", "")),
      cloud=[S("Make a bucket", "IBM Cloud → Resource list → Storage → your Cloud Object Storage instance → Create bucket → Custom. Choose a region and Standard class.", "", "https://cloud.ibm.com/objectstorage"),
             S("Make a service credential with HMAC", "Instance → Service credentials → New credential. Role Writer (or Reader for read-only). Open “Advanced options” and switch on “Include HMAC Credential”.",
               "ibmcloud resource service-key-create yado-one Writer --instance-name <instance> --parameters '{\"HMAC\":true}'"),
             S("Copy the keys", "Open the credential: under cos_hmac_keys copy access_key_id and secret_access_key."),
             S("Copy the endpoint", "Bucket → Configuration → Endpoints → Public. Use it without https://.")],
      notes=[EGRESS, NOT_A_DISK], docs="https://cloud.ibm.com/docs/cloud-object-storage", tags=["ibm"]),
    P("alibaba-oss", "Alibaba Cloud OSS", "clouds", "Alibaba's object storage. Make a RAM user with an AccessKey that can use only the bucket.", type="s3", const={"provider": "Alibaba"},
      fields=s3_fields(endpoint=("The bucket's endpoint (Bucket → Overview → Endpoint, Internet access).", "oss-eu-central-1.aliyuncs.com")),
      cloud=[S("Make a bucket", "OSS console → Buckets → Create Bucket. Pick the region, Standard storage, access control Private.", "", "https://oss.console.aliyun.com/"),
             S("Make a RAM user", "RAM console → Users → Create User, tick “Using permanent AccessKey to access”. Copy the AccessKey ID and Secret shown once.", "", "https://ram.console.aliyun.com/users"),
             S("Limit it", "Give the user a custom policy that allows oss:* on acs:oss:*:*:my-bucket and acs:oss:*:*:my-bucket/* only, instead of AliyunOSSFullAccess."),
             S("Find the endpoint", "On the bucket's Overview page copy the endpoint for “Internet” access, like oss-eu-central-1.aliyuncs.com.")],
      notes=[EGRESS, NOT_A_DISK], docs="https://www.alibabacloud.com/help/oss", tags=["alibaba", "aliyun"]),
    P("tencent-cos", "Tencent Cloud COS", "clouds", "Tencent's object storage. The bucket's name ends with your account's number.", type="s3", const={"provider": "TencentCOS"},
      fields=s3_fields(endpoint=("cos.<region>.myqcloud.com", "cos.ap-singapore.myqcloud.com"), bucket_help="The full name including the number, like mybucket-1250000000."),
      cloud=[S("Make a bucket", "COS console → Bucket List → Create Bucket. The name gets your APPID added (mybucket-1250000000). Keep access Private.", "", "https://console.cloud.tencent.com/cos"),
             S("Make keys", "CAM console → Users → create a sub-user with programmatic access. Copy SecretId and SecretKey.", "", "https://console.cloud.tencent.com/cam"),
             S("Limit them", "Attach a policy that allows only name/cos:* on this bucket."), S("Endpoint", "cos.REGION.myqcloud.com, for example cos.ap-singapore.myqcloud.com.")],
      notes=[EGRESS, NOT_A_DISK], docs="https://www.tencentcloud.com/document/product/436", tags=["tencent"]),
    P("huawei-obs", "Huawei Cloud OBS", "clouds", "Huawei's object storage. Keys are called AK and SK.", type="s3", const={"provider": "HuaweiOBS"},
      fields=s3_fields(endpoint=("obs.<region>.myhuaweicloud.com", "obs.eu-west-101.myhuaweicloud.eu"), region=("The region's code.", "eu-west-101", "", False)),
      cloud=[S("Make a bucket", "Console → Object Storage Service → Create Bucket. Choose the region, Standard class, Private.", "", "https://console.huaweicloud.com/obs/"),
             S("Make access keys", "Profile → My Credentials → Access Keys → Create Access Key. A file with AK and SK downloads once.", "", "https://console.huaweicloud.com/iam/#/mine/accessKey"),
             S("Endpoint", "OBS → bucket → Overview shows the endpoint, like obs.eu-west-101.myhuaweicloud.eu.")], notes=[EGRESS, NOT_A_DISK], docs="https://support.huaweicloud.com/intl/en-us/obs/", tags=["huawei"]),

    # --------------------------------------------------------------------------------------------------------------------------------- cloud file systems
    P("aws-efs", "Amazon EFS (NFS)", "files", "A shared network drive in AWS. It has no public address: this server needs a private link to your AWS network.", kind="nfs",
      nas={"export": "/", "vers": "4.1"},
      fields=[F("host", "File system address", "fs-0123abcd.efs.eu-west-1.amazonaws.com, from EFS → your file system → Network. It only resolves inside your AWS network, so use the IP address of the mount target if this server is outside.", ph="fs-0123abcd.efs.eu-west-1.amazonaws.com"),
              F("export", "Folder", "/ for the whole file system, or a folder you made in it.", default="/")],
      cloud=[S("Make the file system", "EFS console → Create file system → Customize. General purpose, Bursting or Elastic throughput. Encryption on.", "aws efs create-file-system --performance-mode generalPurpose --encrypted --tags Key=Name,Value=yado", "https://console.aws.amazon.com/efs/"),
             S("Open the NFS port to this server", "Each mount target has a security group. Add an inbound rule: NFS, TCP 2049, source = the network this server reaches AWS from (a VPN subnet, not 0.0.0.0/0)."),
             S("Connect this server to your AWS network", "EFS is private. Set up a Site-to-Site VPN, Direct Connect, or a WireGuard/Tailscale subnet router in the VPC, so that this server can reach the mount target's IP address.", "", "https://docs.aws.amazon.com/vpn/latest/s2svpn/"),
             S("Use the mount target's IP", "EFS → your file system → Network → copy the IP address of a mount target in the same availability zone as your VPN.")],
      notes=["Do not expose port 2049 to the Internet. NFS has no encryption of its own here and trusts the network.", "EFS is billed per GB stored (about $0.30 per GB-month Standard)."], docs="https://docs.aws.amazon.com/efs/latest/ug/mounting-fs.html", tags=["nfs", "amazon", "efs"],
      native=[N("linux", "Mount helper", "Inside a machine that is in your AWS network.", "sudo apt install nfs-common\nsudo mkdir -p /mnt/efs\nsudo mount -t nfs4 -o nfsvers=4.1,rsize=1048576,wsize=1048576,hard,timeo=600,retrans=2,noresvport <file system address>:/ /mnt/efs")]),
    P("azure-files", "Azure Files (SMB)", "files", "Azure's SMB file share. It works from anywhere that can reach port 445 (many home and office internet connections block it).", kind="smb",
      nas={"vers": "3.1.1"},
      fields=[F("host", "Server", "<account>.file.core.windows.net (the storage account's name, then .file.core.windows.net).", ph="mystorageaccount.file.core.windows.net"),
              F("share", "File share name", "The name of the file share (Storage account → Data storage → File shares).", ph="yado"),
              F("user", "User name", "The storage account's name (not an email address).", ph="mystorageaccount"),
              F("password", "Storage account key", "Storage account → Security + networking → Access keys → key1.", secret=True)],
      cloud=[S("Make a storage account and a file share", "Portal → Storage accounts → Create (Standard, StorageV2 or the FileStorage kind for Premium). Then Data storage → File shares → File share. Choose a quota.",
               "az storage account create --name mystorageaccount --resource-group myrg --location westeurope --sku Standard_LRS\naz storage share-rm create --storage-account mystorageaccount --name yado --quota 1024", "https://portal.azure.com/#create/Microsoft.StorageAccount"),
             S("Check that port 445 is open", "From this server, run the command. If it says “refused” or “timed out”, your Internet provider (or the office firewall) blocks SMB to the Internet: use a VPN to Azure, a Private Endpoint, or Azure File Sync instead.", "nc -zv mystorageaccount.file.core.windows.net 445"),
             S("Get the key", "Storage account → Security + networking → Access keys → key1 → Show.", "az storage account keys list --account-name mystorageaccount --resource-group myrg --query [0].value -o tsv"),
             S("Optional: encrypt in transit", "Keep “Secure transfer required” on (the default). SMB 3.x encrypts. Yado One connects with SMB 3.1.1.")],
      notes=["The account key opens everything in the storage account. Azure also lets you use Microsoft Entra identities for SMB if you want per-person rights.", NOT_A_DISK.replace("Cloud storage holds files, not a disk", "A file share is a network folder, not a disk")],
      docs="https://learn.microsoft.com/azure/storage/files/", tags=["azure", "smb", "files"],
      native=[N("windows", "Map a network drive", "PowerShell inside the machine. If port 445 is open from there.", 'net use Z: \\\\mystorageaccount.file.core.windows.net\\yado /user:Azure\\mystorageaccount <storage account key> /persistent:yes'),
              N("linux", "Mount with CIFS", "", "sudo apt install cifs-utils\nsudo mkdir -p /mnt/azure\nsudo mount -t cifs //mystorageaccount.file.core.windows.net/yado /mnt/azure -o username=mystorageaccount,password=<storage account key>,serverino,nosharesock,actimeo=30,vers=3.1.1"),
              N("macos", "Connect to Server", "Finder → Go → Connect to Server…", "smb://mystorageaccount.file.core.windows.net/yado")]),
    P("gcp-filestore", "Google Cloud Filestore (NFS)", "files", "Google's managed NFS. It has no public address: this server needs a private link to your Google network.", kind="nfs", nas={"export": "/share1", "vers": "3"},
      fields=[F("host", "Instance IP address", "Filestore → your instance → the IP address under Mount point.", ph="10.0.0.2"), F("export", "File share name", "The share name, with a slash in front.", ph="/share1", default="/share1")],
      cloud=[S("Make an instance", "Console → Filestore → Create instance. Choose a tier (Basic HDD/SSD, Zonal, Regional, Enterprise), a location, capacity, and the VPC network.", "gcloud filestore instances create yado --zone=europe-west1-b --tier=BASIC_HDD --file-share=name=share1,capacity=1TB --network=name=default", "https://console.cloud.google.com/filestore"),
             S("Connect this server to that network", "Filestore has only a private address. Use Cloud VPN, Interconnect, or a WireGuard/Tailscale gateway machine in the VPC.", "", "https://cloud.google.com/network-connectivity/docs/vpn"),
             S("Restrict who can mount", "Instance → Edit → Access controls: allow only this server's address or its network, read-write.")],
      notes=["Filestore bills for the capacity you set, even if it is empty (from about $0.16 per GB-month for Basic HDD).", "Do not open NFS to the Internet."], docs="https://cloud.google.com/filestore/docs/mounting-fileshares", tags=["nfs", "google"],
      native=[N("linux", "Mount", "Inside a machine that is in the VPC.", "sudo apt install nfs-common\nsudo mkdir -p /mnt/filestore\nsudo mount -o rw,intr <instance ip>:/<share name> /mnt/filestore")]),

    # ----------------------------------------------------------------------------------------------------------------------------- S3-compatible services
    P("cloudflare-r2", "Cloudflare R2", "s3", "S3-compatible storage with no charge for downloads (egress).", type="s3", const={"provider": "Cloudflare", "region": "auto", "no_check_bucket": "true"},
      fields=s3_fields(endpoint=("https://<account id>.r2.cloudflarestorage.com (R2 → Overview → Account details, or the bucket's S3 API address).", "https://0123456789abcdef.r2.cloudflarestorage.com")),
      cloud=[S("Turn on R2 and make a bucket", "Cloudflare dashboard → R2 Object Storage → Create bucket. Pick a location hint if you like.", "npx wrangler r2 bucket create my-yado-bucket", "https://dash.cloudflare.com/?to=/:account/r2"),
             S("Make an API token", "R2 → Manage R2 API Tokens → Create API token. Permission: Object Read & Write (or Read only). Under “Specify bucket” choose your bucket.", "", "https://dash.cloudflare.com/?to=/:account/r2/api-tokens"),
             S("Copy the three values", "The next page shows Access Key ID, Secret Access Key (once!) and the endpoint https://<account id>.r2.cloudflarestorage.com."),
             S("Optional: lifecycle", "Bucket → Settings → Object lifecycle rules can delete old files by themselves.")],
      notes=["No egress fees, which makes R2 good for sharing files to many people.", "R2 is not fully S3: some rarely used features (such as object tagging) are missing. File storage works fine."], docs="https://developers.cloudflare.com/r2/", cost="About $0.015 per GB-month; downloads are free; requests have small fees.",
      tags=["r2", "cloudflare"]),
    P("digitalocean-spaces", "DigitalOcean Spaces", "s3", "Simple S3-compatible storage with a flat monthly price.", type="s3", const={"provider": "DigitalOcean"},
      fields=s3_fields(endpoint=("<region>.digitaloceanspaces.com, where region is the code of the Space's datacenter.", "fra1.digitaloceanspaces.com", ""), region=("Same code as the endpoint starts with.", "fra1", "", False)),
      cloud=[S("Make a Space", "Control panel → Spaces Object Storage → Create. Choose the datacenter, leave “File listing” Restricted.", "", "https://cloud.digitalocean.com/spaces"),
             S("Make a Spaces key", "API → Spaces Keys → Generate New Key. Give it a name. Newer accounts can limit a key to one Space with the Limited Access option.", "", "https://cloud.digitalocean.com/account/api/spaces"),
             S("Copy the key and the secret", "The secret is shown only once."), S("Endpoint", "REGION.digitaloceanspaces.com: for a Space in Frankfurt that is fra1.digitaloceanspaces.com.")],
      notes=[NOT_A_DISK, "The base price includes 250 GB and 1 TB of downloads; more costs per GB."], cost="From $5 a month with 250 GB included.", docs="https://docs.digitalocean.com/products/spaces/", tags=["digitalocean"]),
    P("linode-objects", "Akamai (Linode) Object Storage", "s3", "Object storage from Linode, now Akamai Cloud.", type="s3", const={"provider": "Other"},
      fields=s3_fields(endpoint=("<cluster>.linodeobjects.com (Object Storage → the bucket's Hostname).", "de-fra-1.linodeobjects.com")),
      cloud=[S("Make a bucket", "Cloud Manager → Object Storage → Create Bucket. Choose the region, and keep it private.", "", "https://cloud.linode.com/object-storage"),
             S("Make an access key", "Object Storage → Access Keys → Create Access Key. Choose “Limited Access” and give Read/Write to just this bucket. Copy the secret now.", "", "https://cloud.linode.com/object-storage/access-keys"),
             S("Endpoint", "The bucket's page shows its Hostname: bucketname.de-fra-1.linodeobjects.com. Use only the part after the bucket name: de-fra-1.linodeobjects.com.")],
      notes=[NOT_A_DISK], cost="From $5 a month with 250 GB and 1 TB of transfer included.", docs="https://techdocs.akamai.com/cloud-computing/docs/object-storage", tags=["linode", "akamai"]),
    P("vultr-objects", "Vultr Object Storage", "s3", "S3-compatible object storage from Vultr.", type="s3", const={"provider": "Other"},
      fields=s3_fields(endpoint=("<location>.vultrobjects.com from the Object Storage page.", "ams1.vultrobjects.com")),
      cloud=[S("Make an Object Storage subscription", "Vultr → Products → Object Storage → Add. Pick the location (for example Amsterdam) and a name.", "", "https://my.vultr.com/objects/"),
             S("Make a bucket", "Open the subscription → Buckets → Create Bucket."), S("Copy the access details", "Overview tab → S3 Credentials: Hostname, Access Key and Secret Key."),
             S("Endpoint", "Use the Hostname exactly as shown, like ams1.vultrobjects.com.")], notes=[NOT_A_DISK], cost="From about $6 a month with 1 TB included.", docs="https://docs.vultr.com/products/cloud-storage/object-storage", tags=["vultr"]),
    P("scaleway-objects", "Scaleway Object Storage", "s3", "European S3-compatible storage (France, Netherlands, Poland).", type="s3", const={"provider": "Scaleway"},
      fields=s3_fields(endpoint=("s3.<region>.scw.cloud", "s3.fr-par.scw.cloud"), region=("fr-par, nl-ams or pl-waw.", "fr-par", "fr-par", True, ["fr-par", "nl-ams", "pl-waw"])),
      cloud=[S("Make a bucket", "Console → Object Storage → Create a bucket. Choose the region and Standard class. Keep visibility Private.", "scw object bucket create name=my-yado-bucket region=fr-par", "https://console.scaleway.com/object-storage/buckets"),
             S("Make an API key", "Console → Identity and Access Management → API keys → Generate an API key. Choose the member or application that owns it. Copy the Access key and the Secret key (shown once).", "", "https://console.scaleway.com/iam/api-keys"),
             S("Give it rights", "IAM → Policies → make a policy with the permission set ObjectStorageFullAccess (or ObjectStorageReadOnly) for your project, and attach it to the application that owns the key."),
             S("Endpoint", "s3.REGION.scw.cloud: s3.fr-par.scw.cloud, s3.nl-ams.scw.cloud or s3.pl-waw.scw.cloud.")],
      notes=[NOT_A_DISK, "75 GB of storage and transfer are free each month."], docs="https://www.scaleway.com/en/docs/object-storage/", tags=["scaleway"]),
    P("ovh-objects", "OVHcloud Object Storage", "s3", "OVHcloud's S3-compatible Public Cloud object storage.", type="s3", const={"provider": "Other"},
      fields=s3_fields(endpoint=("s3.<region>.io.cloud.ovh.net (region in lower case, like gra, rbx, sbg, de, uk, waw).", "s3.gra.io.cloud.ovh.net"), region=("The region in lower case, as in the endpoint.", "gra", "gra", True)),
      cloud=[S("Make a container", "Manager → Public Cloud → Object Storage → Create an object container. Choose “Standard - S3 API” (not the Swift one), your region, and Private.", "", "https://www.ovh.com/manager/"),
             S("Make an S3 user", "Public Cloud → Users & Roles → Create user (role: Object Storage Operator, or Object Storage Reader). After creating it, open the user’s menu → Generate S3 credentials.", "openstack ec2 credentials create --user <user id> --project <project id>"),
             S("Copy the keys", "The Access key and the Secret key appear once."), S("Endpoint", "s3.REGION.io.cloud.ovh.net, for example s3.gra.io.cloud.ovh.net.")], notes=[NOT_A_DISK, "Traffic to the Internet from Object Storage is free of charge at the time of writing: check OVHcloud's current price list."],
      docs="https://help.ovhcloud.com/csm/en-public-cloud-storage-s3-getting-started", tags=["ovh"]),
    P("hetzner-objects", "Hetzner Object Storage", "s3", "S3-compatible storage from Hetzner, in Germany and Finland.", type="s3", const={"provider": "Other"},
      fields=s3_fields(endpoint=("<location>.your-objectstorage.com: fsn1, nbg1 or hel1.", "fsn1.your-objectstorage.com"), region=("The location code.", "fsn1", "fsn1", False, ["fsn1", "nbg1", "hel1"])),
      cloud=[S("Make a bucket", "Hetzner Console → your project → Object Storage → Create bucket. Pick the location and keep it Private.", "", "https://console.hetzner.cloud/"),
             S("Make S3 credentials", "Project → Security → S3 credentials → Generate credentials. Copy the Access key and Secret key (the secret is only shown now)."),
             S("Endpoint", "LOCATION.your-objectstorage.com, for example fsn1.your-objectstorage.com.")], notes=[NOT_A_DISK, "Credentials belong to the whole project: anyone with them reaches all buckets in it."], cost="From about €5 a month including 1 TB of storage and 1 TB of traffic.", docs="https://docs.hetzner.com/storage/object-storage/", tags=["hetzner"]),
    P("exoscale-sos", "Exoscale Simple Object Storage", "s3", "Swiss S3-compatible storage with fine-grained keys.", type="s3", const={"provider": "Other"},
      fields=s3_fields(endpoint=("sos-<zone>.exo.io", "sos-ch-gva-2.exo.io"), region=("The zone, like ch-gva-2, ch-dk-2, de-fra-1, de-muc-1, at-vie-1 or bg-sof-1.", "ch-gva-2", "", True, ["ch-gva-2", "ch-dk-2", "de-fra-1", "de-muc-1", "at-vie-1", "bg-sof-1"])),
      cloud=[S("Make a bucket", "Portal → Storage → Create bucket. Choose the zone, ACL private.", "exo storage mb sos://my-yado-bucket --zone ch-gva-2", "https://portal.exoscale.com/"),
             S("Make an IAM role and key", "IAM → Roles → Add role with a SOS policy that allows only this bucket. Then IAM → API keys → Add key, choosing that role. Copy the Key and the Secret (shown once).", "exo iam role create yado-sos --policy '{\"default-service-strategy\":\"deny\",\"services\":{\"sos\":{\"type\":\"rules\",\"rules\":[{\"action\":\"allow\",\"expression\":\"resources.bucket == \\\"my-yado-bucket\\\"\"}]}}}'"),
             S("Endpoint", "sos-ZONE.exo.io, like sos-ch-gva-2.exo.io.")], notes=[NOT_A_DISK], docs="https://community.exoscale.com/documentation/storage/", tags=["exoscale"]),
    P("upcloud-objects", "UpCloud Object Storage", "s3", "Finnish S3-compatible storage.", type="s3", const={"provider": "Other"},
      fields=s3_fields(endpoint=("The public endpoint of your Object Storage instance (Object Storage → the instance → Endpoints).", "abc123.upcloudobjects.com")),
      cloud=[S("Make an instance and a bucket", "UpCloud Hub → Object Storage → Create. Choose the region, then Buckets → Create bucket.", "", "https://hub.upcloud.com/"),
             S("Make a user and keys", "Instance → Users → Create user, attach a policy (for example ECSS3FullAccess), then Access keys → Create. Copy the secret now."),
             S("Endpoint", "Instance → Overview → Public endpoint (a name ending in .upcloudobjects.com).")], notes=[NOT_A_DISK], docs="https://upcloud.com/docs/products/managed-object-storage/", tags=["upcloud"]),
    P("contabo-objects", "Contabo Object Storage", "s3", "Low-price S3-compatible storage. Buckets are addressed by path, not by name.", type="s3", const={"provider": "Other", "force_path_style": "true"},
      fields=s3_fields(endpoint=("https://<region>.contabostorage.com", "https://eu2.contabostorage.com"), region=("The region code, like eu2, usc1, sin1.", "eu2", "", False)),
      cloud=[S("Order Object Storage and make a bucket", "Customer panel → Object Storage → pick the region → Create bucket (there is one bucket per 1 TB step).", "", "https://my.contabo.com/"),
             S("Find the keys", "Account → Security & Access → S3 Object Storage Credentials: Access key and Secret key."),
             S("Endpoint", "https://REGION.contabostorage.com, for example https://eu2.contabostorage.com.")], notes=[NOT_A_DISK, "Contabo's object storage is sometimes slow to answer lists: keep folders small."], docs="https://docs.contabo.com/docs/products/Object-Storage", tags=["contabo"]),
    P("ionos-s3", "IONOS S3 Object Storage", "s3", "IONOS's S3-compatible storage in Germany, Spain and elsewhere.", type="s3", const={"provider": "IONOS"},
      fields=s3_fields(endpoint=("s3-<region>.ionoscloud.com", "s3-eu-central-3.ionoscloud.com"), region=("eu-central-3 (Berlin), eu-central-2 (Frankfurt), eu-south-2 (Logroño).", "eu-central-3", "", False, ["eu-central-3", "eu-central-2", "eu-south-2"])),
      cloud=[S("Make a bucket", "Data Center Designer or the IONOS Cloud Panel → Storage → S3 Object Storage → Buckets → Create bucket.", "", "https://dcd.ionos.com/"),
             S("Make keys", "Object Storage → Keys → Generate a key. Copy the Access key and the Secret key (shown at creation)."), S("Endpoint", "s3-REGION.ionoscloud.com, like s3-eu-central-3.ionoscloud.com.")], notes=[NOT_A_DISK], docs="https://docs.ionos.com/cloud/storage-and-backup/ionos-object-storage", tags=["ionos"]),
]
