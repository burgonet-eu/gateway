---
title: "AI gateway on Kubernetes with Helm"
description: "Install the Burgonet AI gateway on Kubernetes with its Helm chart: secrets, configuration, storage and detection of personal data."
---

# Kubernetes

The [Helm](https://helm.sh) chart installs the gateway, whose image contains the detection of personal data. It works with any cluster, in a cloud or in your company.

## Installation

Put the keys in a secret. Its names are the `$VARIABLES` of the configuration:

```bash
kubectl create namespace burgonet
kubectl -n burgonet create secret generic burgonet-keys \
  --from-literal=BURGONET_ADMIN_SECRET="$(openssl rand -hex 32)" \
  --from-file=OPENAI_API_KEY=openai.key
```

`openai.key` must contain the key without a line break at the end. Then write `values.yaml`:

```yaml
existingSecret: burgonet-keys

config:
  models:
    - location: /openai/chat
      model_name: gpt-6-luna
      proxy_pass: https://api.openai.com/v1/chat/completions
      api_key: "$OPENAI_API_KEY"
      parser: openai
      anonymization:
        types:
          CREDITCARDNUMBER: block
```

```bash
git clone https://github.com/burgonet-eu/gateway && cd gateway
helm install burgonet charts/burgonet -n burgonet -f values.yaml
```

The names of the services start with the one of the release, here `burgonet`. To open the web UI and create a token:

```bash
kubectl -n burgonet port-forward service/burgonet-internal 6189:6189
```

then go to [http://127.0.0.1:6189/](http://127.0.0.1:6189/).

## Settings

`config` takes all the [settings of the gateway](configuration.md), except the addresses, the ports and `db_filepath`, which belong to the chart. The others are described in [values.yaml](https://github.com/burgonet-eu/gateway/blob/main/charts/burgonet/values.yaml).

- **Never write a key in `config`**: it is stored in a ConfigMap, which is not protected as a secret.
- A change of `config` restarts the gateway: the service is interrupted for a few seconds. After a change of the secret, run `kubectl -n burgonet rollout restart statefulset/burgonet`.
- `ingress` opens the gateway, the administration and the chat, each one at its own name. Only open the last two to those who need them, with https.
- `resources`: the [detection of personal data](pii-protection.md#resources) takes 0.7 GB of memory, and is faster with more CPU.

## What to know

- **A single instance** by default: the tokens, usage and audit are in files on a volume. See [High availability](high-availability.md) for several ones. Kubernetes starts the gateway again after a failure, but requests are refused in the meantime. Use block storage: network file systems such as NFS have not been tested.
- The volume is kept when the release is uninstalled. Back it up: see the [storage of the audit](audit.md#storage).
- The containers have no privilege, a read-only file system, and no access to the API of Kubernetes.
- The metrics are on the port 6192 of the service `burgonet-internal`.

To use the models of Azure or AWS with the identity of the pod instead of keys, see [Cloud Integrations](integrations.md).
