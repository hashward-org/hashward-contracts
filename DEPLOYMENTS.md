# Deployments

Robinhood Chain mainnet, chain id 4663. Explorer: [robinhoodchain.blockscout.com](https://robinhoodchain.blockscout.com). Every address below is verified on Sourcify with an exact match.

| Contract | Address | Deployed in block |
| --- | --- | --- |
| HashwardVaultFactory (cap 0.1 ETH) | [`0x3045e852c33708c4BEd402c7cf37672DcD561EEc`](https://robinhoodchain.blockscout.com/address/0x3045e852c33708c4BEd402c7cf37672DcD561EEc) | 129951445 |
| HashwardVaultV2Factory (cap 0.1 ETH) | [`0x6708159f16e98a9fD15C403e77a2f5dAEE890Eb2`](https://robinhoodchain.blockscout.com/address/0x6708159f16e98a9fD15C403e77a2f5dAEE890Eb2) | 132270653 |
| HashwardControllerFactory | [`0x3BcfaF8EECB0f554A472647789Bf51fF88e19B58`](https://robinhoodchain.blockscout.com/address/0x3BcfaF8EECB0f554A472647789Bf51fF88e19B58) | 132211019 |
| HashwardAgentAccountFactory (cap 0.1 ETH) | [`0x66142Fc50580DCD83fc3ECe2DA3B2a60B53C11BF`](https://robinhoodchain.blockscout.com/address/0x66142Fc50580DCD83fc3ECe2DA3B2a60B53C11BF) | 132316751 |
| HashwardTripwire | [`0xA4c6Aee2bEc6E71bc48d827cE6eAA4adc9F66CcC`](https://robinhoodchain.blockscout.com/address/0xA4c6Aee2bEc6E71bc48d827cE6eAA4adc9F66CcC) | |
| HashwardTripwire (public drill) | [`0x5D74Fb6F6Cd5a2c0DE5cE8c17594b9DEEdD1044B`](https://robinhoodchain.blockscout.com/address/0x5D74Fb6F6Cd5a2c0DE5cE8c17594b9DEEdD1044B) | |
| DrillToken (HDRILL) | [`0x3Dd2c25D171705Da1690c3F662EE47350F6c9F18`](https://robinhoodchain.blockscout.com/address/0x3Dd2c25D171705Da1690c3F662EE47350F6c9F18) | |

## Proof instances

| Instance | Address | What it shows |
| --- | --- | --- |
| Proof vault (v1) | [`0x9303b0c612B71981d7C705fe18A919B1bd98a29D`](https://www.hashward.org/v/0x9303b0c612B71981d7C705fe18A919B1bd98a29D) | A real withdrawal signed with Lamport key 0 |
| Proof vault (v2) | [`0x57c6EC5ABB676f0213549FF9a54CEDa7Ffb4A736`](https://www.hashward.org/v/0x57c6EC5ABB676f0213549FF9a54CEDa7Ffb4A736) | A send inside the daily allowance ran at once; one over it waited in the public queue |

## Runtime code hashes

An address is a Hashward instance only if its runtime code hashes to one of these (the 0.1 ETH cap is part of the code):

| Kind | keccak256 of runtime code |
| --- | --- |
| Vault (v1) | `0xc738fb9761497c61983d92a3f2acd9658d83094907537e7473c1478be10b76ed` |
| Vault v2 | `0xa24035af042888962e7425170965cedd9f234e3dd3074d1c70cfa8031afb8a9d` |
| Controller | `0x0222ea14ff587b5dff2c878d34066740fe00c825ef483bbcf961d9fdb46cac03` |
| Agent account | `0x28ab4b9702dd6dcd15bd350a5b0b12663abcf602ea892b4e8f87931236d94c4f` |
