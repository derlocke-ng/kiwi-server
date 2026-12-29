# Amazon EC2

**Untested.** Written from the official AWS API descriptions, never run against a real account. Every call was compared with that description on 29 December 2026.

Enter `access_key_id`, `secret_access_key` and a `region` listed in [provider.yaml](provider.yaml). Include `session_token` for temporary credentials. Sign in again when they expire. kiwi-server orders nothing and does not ask for `image_id`, the regional AMI to launch: only somebody who calls `create` adds it to the login.

The program signs HTTPS Query requests to regional EC2 and STS endpoints. It never uses profiles, environment variables or instance metadata to find credentials. [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) checks the login and returns the account ID, caller ARN and user ID. EC2 operations need their own permissions. The clock must be accurate.

## Instances and power

Find by instance ID, exact Name tag, DNS name or IP. Ambiguous names and addresses fail. Inventory uses DescribeInstances, DescribeInstanceTypes and DescribeVolumes. Disks show EC2 device names, EBS sizes in GiB and stable volume IDs. Guest device names can differ.

Start and stop wait on the instance state for up to 15 minutes. A normal stop comes first. If EC2 still reports `stopping` after two minutes, the program asks for a forced stop once. **A forced stop risks data loss.** Check the file system afterwards. See [StopInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_StopInstances.html).

## Snapshots

Only the EBS **root volume** is included. Data volumes need separate backups. An offline snapshot requires an already stopped instance. For a live snapshot, quiesce applications first. The local preflight checks power and root disk only. EC2 enforces permissions and quotas.

Creation sets the tags `Name` and `kiwi:instance`. Listing, reverting and deleting use owned snapshots with that instance tag. Keep the tag intact and use unique names. Revert [replaces the running instance's root volume](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html) and can reboot it. The snapshot must come from its current or a previous root volume. The old volume is kept, because deleting it would erase data that nobody agreed to erase. Kiwi names its ID. It costs money until you delete it. Snapshot creation and root replacement poll for completion. An operation may continue at AWS after Kiwi times out.

## Renting and terminating

**Creation incurs charges.** Give an AMI as `image_id` in the login, an instance type as `offer` and the same region as `place`. Check the AMI, networking, costs and compatibility before launching. The program uses EC2 networking defaults. `ssh_key` is the name of an existing regional EC2 key pair. Give plain text as `user_data` for base64 encoding. Either may be empty.

Kiwi checks all pages for the exact Name tag and the regional [ClientToken](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/Run_Instance_Idempotency.html) derived from the region, name and a counter for that name. The counter starts at zero and advances only after EC2 confirms termination through Kiwi. Retries keep the same ClientToken. Ended instances from earlier orders no longer match. Conflicting matches or a spent current token stop the order. Kiwi announces the ID and checks that EC2 shows that exact instance running with an IP address before returning `id`. A single live match gets the same checks.

Keep the [latest private token](../README.md#methods) across retries. A definite refusal of the order or a successful `delete` frees the name. If the answer is uncertain, Kiwi remembers the name and will not order again. Check the EC2 console for an existing order. If there is none, sign in again and order anew. Signing in clears the order history for all names. This also resets the counters, so EC2 may still recognize an earlier ClientToken.

Termination targets one instance. The root volume may be deleted with it. For each other attached EBS volume, Kiwi requires `DeleteOnTermination=false`. If the flag is true or missing, Kiwi stops and names the volume to check in the EC2 console. Retained volumes can still incur charges.

## Not there yet

- EC2 fixes the boot device. `boot_order` can verify an existing EBS root for `["HDD"]` only. No ISO, disk formatting or rescue group is provided.
- Offers use DescribeInstanceTypes, without Macs and without types that are not sold on demand. With an AMI, DescribeImages supplies its architecture and root size when available. Without one, disk size is unknown. Price is null because these APIs have no price field. Instance store disks are outside this EBS inventory.
- This program uses the regional amazonaws.com endpoints in the manifest. Other partitions and custom networks at launch are outside its scope.

## Signature tests

[The AWS S3 worked examples](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html) give known Signature Version 4 values for GET Object (a byte range of `test.txt`) and PUT Object (`test$file.text`) on 24 May 2013. The tests check both signatures offline. The stand-in also checks signed POST bodies and session headers for [EC2 Query](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/Query-Requests.html) and STS.

## Install on an existing server

`reinstall` stops the instance, sets the user data, starts it and replaces its root volume by Fedora's CoreOS image for the region ([root volume](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html), [user data](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html), read 2026-12-29). The image ID comes from [Fedora's stream file](https://builds.coreos.fedoraproject.org/streams/stable.json). The instance needs an Elastic IP address and the shutdown behavior Stop. The access key needs `ec2:CreateReplaceRootVolumeTask`, `ec2:DescribeReplaceRootVolumeTasks`, `ec2:DescribeInstanceAttribute` and `ec2:ModifyInstanceAttribute` too.
