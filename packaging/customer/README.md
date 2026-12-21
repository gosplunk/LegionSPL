# Prepare the offline investigation release

On a trusted release machine, build the clean, revision-tagged Legion image for the target's Linux CPU architecture. The packaging command consumes an image already present in Docker; it reads the license and customer packaging files from the matching source checkout.

```sh
revision=$(git rev-parse HEAD)
python3 packaging/customer/build.py "agtsmith-ui-deploy:$revision" "/path/to/release/legionspl-$revision"
```

Copy the resulting directory as a unit. Provide the printed manifest SHA-256 to the customer through the release delivery channel. The checksums detect incomplete or altered media when checked against that trusted digest. Each Linux architecture needs its own native build and validation. Follow [START_HERE.md](START_HERE.md) on the customer machine.

The image is assembled from a fresh root and approved runtime inputs. Private development layers, past investigation artifacts, node registrations, historical runbooks and training data are excluded. Verify fresh bootstrap, a complete Data Domains build and a native investigation in rehearsal before promoting the release. The base investigation service uses persistent configuration and investigation volumes. It does not ship a Splunk installation or model weights.
