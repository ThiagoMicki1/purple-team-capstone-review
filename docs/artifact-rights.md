# Model sources and licenses

The public release includes four bundles with nine model and input-processing files. The source datasets, training and test inputs, split records, and private audit and incident records stay with the capstone research.

The project code and documentation use the MIT License. Keep the source credit with the model files and follow the terms of each dataset. [MIT License](../LICENSE) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) · [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/)

| Model | Training source |
| --- | --- |
| Shared SQL injection and XSS model, and separate models for each | Derived from Marija Popović and Pavle Vuletić's Multi-Class Web Attack Dataset v2, DOI 10.17632/zhzd5j9ffy.2, under CC BY 4.0. [Dataset record](https://data.mendeley.com/datasets/zhzd5j9ffy/2) |
| Command injection and path traversal models | Derived from version 1.2 of the SR-BH 2020 multi-label dataset, DOI 10.7910/DVN/OGOIXX, under CC0 1.0. The published model settings omit the hashes of the original training and validation inputs. [Dataset record](https://doi.org/10.7910/DVN/OGOIXX) |
| Synthetic DDoS flow model | Trained on flow summaries generated for the capstone. The project used synthetic summaries for this bundle. |

<details>
<summary>Model file names and SHA-256 hashes</summary>

| Model | Files and hashes |
| --- | --- |
| Shared SQL injection and XSS model | `shared.joblib` `05a49b0bf0c70fa289b976010aa61b1c9ddf0902eb485c852f37dd229f5c2828`<br>`tfidf.joblib` `bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd` |
| Separate SQL injection and XSS models | `sqli.joblib` `d2d50cc13c962c4fffb3a6e1b65f099358aaab9276598944bc6a2017b6582738`<br>`xss.joblib` `ed2894eaa1328321387a4521ff144d223e3719e69c75b3f191cada884fb00271`<br>`tfidf.joblib` `bd9ec5824b779b263e4b6ac17891ef64e9b43a86063abc1c04a8fffe145180cd` |
| Command injection and path traversal models | `os_command_injection.joblib` `57a57f505adbebf194c657efd5335699ff1897dab97f17792eca664bd2e17828`<br>`path_traversal.joblib` `e484ba546580af53187b025f92218fff138294a9cac61acb30b39fce7c7c9945`<br>`tfidf.joblib` `3d5d0223845fc07b0529c44938d4870c7456cbe7437ee17c087216d9f6672e65` |
| Synthetic DDoS flow model | `model.joblib` `d94492337b3247cfb8ebdee9ba32a6ffbf0e12ffdcd3cbf8aeaaecd27a1372cb` |

</details>

The [model catalog](../catalog/catalog.json) records hashes for the runtime settings too. The offline verification checks these published files. [Verification command](../README.md#start-on-your-own-app)

The [dataset register](datasets.md) lists the other sources and generated cohorts used or reviewed during the capstone, including data that did not qualify for a released model.

The Superviz26 SQL injection model and its router stayed out of the published catalog because the evaluation missed its false-alert target and the team could not confirm rights to the additional training data. Baseline, login-abuse, and port-scan models stayed out because their evaluations did not qualify them for an operating mode.
