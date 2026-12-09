import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256, shake256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { makeRng } from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual as notEql, ok, throws } from 'node:assert';
import { __tests, lean_sphincs_automated, lean_sphincs_standard } from '../src/lean-sphincs.ts';

const SLOW = ['1', 'true'].includes(process.env.SLOW_TESTS ?? '');

const {
  N,
  LAYERS,
  K,
  A,
  V,
  W,
  T,
  MSG_LEN,
  SIG_LEN,
  TAG,
  CONTEXT,
  FRAME,
  AddressType,
  writeAdrsAt,
  position,
  createCtx,
  prfMsgInto,
  digestMessage,
  createLeanSphincs,
} = __tests;

const sha256Hex = (b: Uint8Array): string => bytesToHex(sha256(b));

function ramp(len: number, start = 0): Uint8Array {
  return Uint8Array.from({ length: len }, (_, i) => (start + i) & 0xff);
}

function rngBytes(rnd: () => number, len: number): Uint8Array {
  return Uint8Array.from({ length: len }, () => Math.floor(rnd() * 256));
}

function evmMessage(tag: string, j: Uint8Array): Uint8Array {
  const t = utf8ToBytes(tag);
  const a = keccak_256(concatBytes(t, j));
  const b = keccak_256(concatBytes(t, utf8ToBytes(', end'), j));
  return concatBytes(a, b).subarray(0, 36);
}

function sharedInput(bytes: Uint8Array): Uint8Array {
  const buffer =
    typeof SharedArrayBuffer !== 'undefined'
      ? new SharedArrayBuffer(bytes.length + 2)
      : new ArrayBuffer(bytes.length + 2);
  const view = new Uint8Array(buffer, 1, bytes.length);
  view.set(bytes);
  Object.defineProperty(view, 'subarray', {
    value() {
      throw new Error('decoded caller-owned input');
    },
  });
  return view;
}

// Verifier vectors from formal/Tests/Spec.lean (top leaf 2^18 - 1, index 0xffffe21)
const SPEC_HIGH_PK = hexToBytes(
  '000102030405060708090a0b0c0d0e0f1011e9420a352a0da6382be6bac07d089075f591'
);
const SPEC_HIGH_SIG = hexToBytes(
  '00000000000000000000000000000007b2789bb51c8b98e56639a3a33c75655153d60d5f743626340968212118896ca7a44193c99ee3d89efa79c407f4c987480a991d7c48bed5c7b9dc81a4c0f7e8c5d8bd02e946b7b711a84077431212ee69d780a1cb444e58f5d2b7dc36abee1a4074b72106df50b73ed25ee68515cfc008794563f4bb24d0f6cec2969447f9161e92a7fcdbe9f38ad490ae666ad81f2c88aa442fe732f89a5c462fc5d0266484e9b7da5a0ba1b21d25cbff29bb8ac20a9cd15b219abc4d5114f20a2e4f9b2cba924541cdba09572af0cca23d2dc3b8f8d55c1e2e50be8da27862722d0bb8e109af91e0e1bb02c31c37c8ef1de81a41d09e8d3f5a22e4ddc6fd3a6604204137b1ca985709664e5f08d802760d8c98cda6d7d9ef6489f43549a26c3ee74cad8e9e497eefc3c31274eafe14bf52932b92d27720d6f2eb93c5f4698c2e1aea674a37c69fa01c060ed90d43a2325fbb865c74bede19d8a09b996294ef2c5db2013252d00c2e4da0d06afb1b0e498cb8faf7db7604c351a8dbd58d6a119861e08d05b313b20840699595e0ea4f317285680fe3353000aae02bd58927144854f9f74627c33dd4de30f5f6a2dd4d870db9d27528cec8dbed9aca75a93cd3095d4913c55bfdd2ce8086dc0acd06094efcef015218c8f18c174994d436fe943261d6ce60457c72f9424d40454db706b8241fa49ed4a15fc1327c0740d78f0b35d375cb7669c36ef9d3f232ba55ad5fee4ec0a26aa8101a7e62432356770911cc7c388b1ad7b7ac278e87646cfd82372f6a3f5bd6475c6d8f83f118edf5036f0a2576a26f2866b55c1576d9e512f9d81292f8ff391e64ebeaa4b620933243b3fa1678f3eb59bd18139f237d07a3852b2febf8817b3cc850f8aa0ebe2c4257aa995b2245a33a2fb01535f80a55fcd0a8914a64caa92495748e37ef0adee765ad61b25baae90b93cc9cc95245113d8b55e1bf01e0c47ce04f387397e69869805d946bde0be4debca96334b9a378eaddfcc3f93faf23d7bc43a66fa0fc2326370cf87d3d41d99fb341adf30cd89adb4ec8dd2b6504de5e249c75c8aa0cbe9d3f46b5ac73bac94f7fd2c2e2400540474490ba0162441951549f72bb3f6899100319449ef5f21e5a6f3f742565a6c4e920a7d862128c55495d667594e6decb718768354addd513e1d4848fc0a33d77e4b38786984a8cb05b782ade8412f8c879cb64a074460b6aca9538e867566c40c0cd12a915b1979394c1ba1b059895ea546bd7232fbb21f37b59fd6a0a4d5e35eb602119d656455b7c61751e3e00edf89a705feed823a0ef8645ad8f61933ad404d9407ab271c0d47fa5038313004fdbbda8f037cc10806b299a83a71b0ee63df5512d213f5d802f52a9e25f4147c2e8567e340139e770a357ca6225da27ef6f3be4abdc75082a451f45c6df0336067a6dfeb5e19829cad167512e7b736870f7fd0b34a3c3c5adf3a307d82f73402b8b8c9bd4b7911009a3b391c3cae0fcc241c79aad261f711d6a7071b356c66cd675d2ebec1780feb320d79ecf99c102682d1130b5827fbca3010ad553d0a58fd1b2a8e4b746595d59e6542e6cb72edf540dfda14bf15236d6ba6c67a94dbc6e87f0d0cf63ee43dc3fbebe48a3dab2c7f155ba3443fc7902a800a7fb7bc535eaa8a272fd45f517ec8bcb13dd3bc7cd8756ef0b9f91532478273854ef6a1de49d8621418bc1a581fcbdb735daeba446b9e3687bb4ae2e57941032e2e974b9f64064011fa577a6c85141c4a207a435288dcc8315264692030edadddacb4954501fb95aa3c435412dbaa8dfecfd19e1129b860e033452d5588a26a6adad3df51b283a4424f3b4b6a83304999eeddef5685173aa58e516302b5d3cfc858d52082cbc641e5749d9523fe8c0a3114e9ac69ad32dfa7a668a6cfa54b9c80a52203d6f74a808dee981150d6b38f860e5c9a83197cbe1c91d2885bc4693e946b7ee43b1936b66c6458d34c13ef9ed797d3a4bb4384221935ba63a2c3a96d0355f9de30331b6853cbe8d5c01a720c0270f56f2b887b48afd0418d172e6c3866df2524afe787f48fe919ccb2c60b510a60659b37557216d70d4774a12325d6db4698c4b80e1c3beeb71948d19972aab6609dd070cf7109ec3cd703711d121301d6f9be5cd405788442589273ac2e2a02078e4d885f0811f0cff3cec0b76cd903859c8b3623714aaf5508f5804a9648f14468cb4c9c997de9a317587261d68c4e2e1eff7b6608bb59d403261ddaa66a352770ffa3c652c89ee66238bd713b2161fbbb7fa84990ba0585ae9c50c977fd0e6e272719306bf84a8d116f04e1fe07f8efdb5af3ca3690160e296be0bcd5028a4faa889213937ce709dc0c81fea1d8adc8e01905b17337aa1c27cd286e480117e6357214e624c27c910ca2b4ee0affe8b915639a32a39dfdbdd12479939a9cf8ae35e551627aa657b6c0a4b341266227ec4fbd9c66021d6e51087cf887b74a7fec7eb44a5c1e4dfe56afc43e9e51f790b6d7733afc5ff6175cc41512f41f7d7866dd1f40922f7f212c696491577d65c6a2571f12db1cf9f944e206862040c90912dfd7cd02bb4fda0a4391c0ce0fd54785ff489a48389beaa0a6ff37dfde3e5ce27dae1d5aa4b22470870f97e8b6f9900b3fbe9a1deba6d7eb9d6f9671f7645fac02580378914b26705d5e5997269a90ed3fcf0536f280dc4c9562ceaf4c62033b7db9f61286d71439a7ccc018a16ceb88a9ddb82567f44d34d08b09a9b266fc9abd4509fe5d12c376fc5466cdfc3c48321a5c595fa22b493ec6a83a8f18e3b9a24719be93a1af69438296563dfb0197a26d3c82ce7f291f1c8abb826f268f66c7f29a5acc14be70192415f5d5ccde17927d5ef673b6c90784dd0ab089b18933108afd73caf50ed4a5748ce43c8d75e80e3a8a5e31a6c2dd07358eb98147d656d8b7a108b5a335a150641a46058391c4f602ca8918bbf1d94a7479bf105ccea4b399ddf626c70ef1035a0065814a3d4c6c7a19b2cddb977f2daf129599ba78fb1408bfd7c812ea4f60d5b9b55a2bfdef5fe72cc5ebee2229ab88d9dcbcd872f62282ff0e3a782f2f21dd00f4a6e01b485c94d434604ae53960e564feafdf3b234cc24aca2b60cd11b0eacf2ae35eddb8ee49b947815e25f0a54a8d886f5737b1316fcb3790012e4369428f003ed03e61f52e1f7659309ced423aaf25fb366599c968aa57267c03331edfd7d940414ef2fed886885d3a5c7b9099b4fe0efca29281416148d86f07a282f3e479e30b3eec0cd6e377ab2db50608007a9e9f7a380f331224290145c15a1b1f9edf5dccb174f427b42d9a5e7372b50005abf986fb023f102442c18871b8509afad142237d65228c186ffebeaa89d7c02d0a384cf0ca2925d75ec03ffdd2602692a91d7a41d7f2c661b3e2091419c050a9c2ba7b80a3aaa895cf57e3d75c85cf7eac5012a5edd9e9302fbe78ed4579c20878c336ebb7150bcfd141710c6c4c99c26eaf65392c6adb6922d58b9801b5983dc17bc7197e63831ceb11928abc0f4a9a711a7976d5aee5bdb7dfc26a36fcce97f512c0c0dc97841c21cd92d1e7c7a333f91574cb35c0a9c1ff95d81c43a000888669c9cb9a3b3b3f857319cec6bd2a27b3af792e056e23a35a8ba8d4c1a534ce0a590017ea829f8f172bbe1d3b7943bbcad3ba727721fe73b591dd58f4cbb0e17632aa4e17e4dd0a8004d93c18d0c2d9fa78c65a54c7c8520dbde81047169a1c60c5f509a6a95c71f2bf7eb28b626d11b7af70ad5b84a4dc94a638f4a7cb6916b2579aec27f0a4396cbdb4d7828feeb91ac4f2e9f864a05a6205f75e418d4a6012697f750e50a56a24e07f12213fb956bc5aaa793b3ba7a6b599316bb0c2612f8d9c46dfb80c3e1804bc7e4a5b56129268682abc9d9bc547c8da337796af02ce7ec43ae833ad3feffa31f9aa3a6767b9e408f05d1010543b0d58345b042c8495362216ebde154dcae06a711ac9cec13c82a70a366998721216e84bbeabf96fb40567e18b754974abf7fee9a95f28ae20e6e27e1c6715ac6565ce59b5ede48ba15941d88c142c93137d9dfd91f60e40a49e9c6f33cad11239e20b3abf73a59b679ba8a7ad5f54c4bc03615abe0f5298c514bbc0200e500327d9690afb8067219a24d1b2e917c24efb312037bd23e44f255bea88dc2f53358a2070ef4bc4be864248209aecd138b8cbff99d69f79f09c2232f77429d9c621d72a0270cb77c72d47bc8fc256e3a59a626387343cbe485bce38afac2d8a0d0ff411e72df40179d603e24e8217e01cd00e80b189e1635e69d23da10d4fdf4afb5e73a9d9b3599ed8072a173a6c32c4dbd5e6307fa6dfd3c9ef35e1c4109992a1629347856925b022664fe3a6c61b54eb876a393f0239207a7e56a99bd280e61424c52bb94b2de9239f6be3203c364eccdb2df1418bdb81790a4dedc12646b5d1610078445c6485a83ba3c4b67bd091065220000011d701d88441bb763ee310b5d3e53e00e2ab0d007a8983b072f27f8045b9598e743d62b2cf038f0e83d5074f452bb80728db1968075092997e26b55e7b25607069b97540d73417193c756bcfb9fa6cbf3258c7a107a982d85fbee882f0df3eccd5f977ee42e8ef53058c52e55a5b1ada6f99021ac59e7db1da1b9c08e0c35454fedf5369ec780e9fe2a5076f9aed569b4d6573337d38f5a0f0a02bc2f94aed4df638eaf56a66da307dcace6d2547b31699c48d63ea55d558329227749953466bf0f6f3d707c1b208d5b9d453295f370cd2a94fe5a0b16467384626cd537ff55864f2248bb3c62e91e9805f5b038f667e101ad2b4821ea14c33216a221cb9e4378f1312411e7edc8d6448514c6b411be8e72dd8c7446746c8dc44b892bdc5689085f8f4c7f85a7e17d0b41e0548816273d8f88df6ebce4eef8b04e9684d46c067972b8bfe04a44e9a0058bc34404a19ec2f76c6bd7ed35707cfcbceca310ed5440d4dbdfcf0b4f393a03243ac5f645f0c468a456473c2fa0e38f26446d8b2f4a49826e35475f67089fc645a7052928fe7f9ff4d361764930219574c40b59c7e01324b31c95ab1a118a515ba65dbe61c446ee87f0ab785e47b49b64ef9f71133ec6ae45155eae671a596242cd80ab914ab56ff322976b417c3781268046be4c4aaf42bcd64c541e7e3cff397518b8fb7d07a1e9749b2ae54d6e8335068916c06b5497f66825f112ce81c5d66e94606039e3f8466837dca22a26594ae89f9c36abc1f56f0977b53922a9afcd9e5993f5ab751241f9149a785a16252ed443f71aeecfde1a8b51ac18b91fc1583e1557e12141ebf677e01cd40a969a0b694125888534a1ece3c903a72fb565bea1d3e678d6db7fde0679229162ae45873d1e53769d9779e71f77f4a237c57d6160f9dbecbcbcc63f19976b654f041b91c2fcd496a2219c6f0a6d8ff9a98d9a81e2cc952c0ffb473f4b9da587aee4e847a55cd39c1138fb98a5c80f30a8c7d4616e14a7deef8933b7ae039a732a03a0cad352917cc7acf78e0900001029e3d311e3ebf4c1f6d42fc973e7393031006517c1b6ad5e33f957f7bf4a9839abec9d6f737bc4472235edd3902f9383f3e38b2b2c1a701a4819c807770783459f1d4103a1fa1176c35c3ee81bb84df502d3eeab3accf5891ee8769e2f84d3a2602ce5c24d1ed63b66c34df1f4ee555ff6cf012b302c335ffab9e1cfc29141b242d275ae8b53cd55ef2a47c7c73a2704f07175bc11c26f3d1ecfd17d4710e00c669218cc47e07aa84740a2ed4b69470908a3d400328692d37a59517cb937b67621dc9a9dc1fcb501ef3cfbf7dc5a428ff155a840f3bf7788fd4d684f7189bc08f17c273ed3c01bf29542ff1bb4f03a712d5e8ab0078026bb93cc9588ee80165f0b6bef9e36f0bd2e030c2f1f856fe45ba14377a7b35bcf37d7675b637483299aad4720d63a2c1c187e4830d493190dc6b508b6a7166598ba990f49dde15ed0ec91200ed683280489f77115ab188a4adbe3ad60fb0e07a7d02d39682ed1930425c90fab6f4bc8e1de5a57527f5cff91ee86b053cb2466a2d03c34364a64a94bd719d3b71ba4f1e3a6682be5def10ca395e1a604c86a44c2e07967f8f8dad52b185ad85e64550641ae244dc499492244e4df123404ad6fb707dd5471b0c4b973201bfff12570d1256a0eb8fbf1b600be3af99ea0ed1f49951414271c06f5d938e96c954442246a3542e28e1684ed773c73db3d728bc22eda412a06243c192daac3a0ca4eb54d7718e4e21845972dc30993e45e4e88509f67b4579dea7ee27874f61fd559eb954c553db39c60659ecbb7b1163ba9b007ffa1a643af74d6055a2f90c435fc9080c525160be94a86de6b29af65abfe26f511cbd283fd98bc1e57aac1b620f227ce0eaa537232b6a26b0a408ec19908d33d05fedd96f77758a8bbee6d0d32dbb01ff73895ab8d4797bce2547c0486d6422f5f234b178a7ab5e647b9ff982d73cf973e38279408bccb0e9b32e1a996d78afe9d7a2de0692aebd78deaa801f54e4850a6dc844071e407b5d18aee969106c08f461cb86cf5228bae12d9411cb5cd00000172c6b2585e8c7e244077506d69b6da37d4119bc4f84f9c03486526bcc8e1953e6a9efede19c29b9da56467ef4ac3dee1ea988296f453d67130d0e86b3c8049392c08be5144110729bc4bc2e546475bcf9e15ec76c15777222be8b24f0652902d914b673402d4a32f37a45f6d34e3e824728b1a186dfba030320292f0768eef33e023dd75e15e0d774bd4ad47640014321e6f5da1d465a0df3f1aee3072bdfcf0597fd9de91a9efca05d00d6c425f63ea02541e2407aa1962394eae9e1e5eef616f9b2fce6c68039142ae13b29c84529d4bb8e73bef474885d5eb35b54d87abd0980f928bdbbf24c48ee76b565322918bd17250ea74587726dae845b25b9c7a4e3877525656304d6dc1884d2cb2b731057c958f87afd97ad3d563bbafc35838b6e4eeb4e2ae763465e33694c16c43f45e0230ec25bdb45b933241ff71875eda7bafdade8c37720fd385c8fa07f3b48fba1224ed4a4233f1a1df390a25a99e839e0eff43ae37ecd88628b4d96e5796b72ea255e51cbccd6fdd3b10ace9dfeccff2ce6e180954d675d34d997256995723e5c1c576e83eff38d11f6b13ccff09e0cd8f574bf8aab31d276dc10ccf7287049b654b6cffeaae791fa1495e86365dc90291a6840ac597666831967c7042d9195e43fd8255b075c0e392d118ebfa4923f94a3d09fed05e4d993c1d91dc69f7c7d74b2d665492d2ac744b5d728ec6e41f179b90678c85f430a2961744fc399ea31cfe4256b1c23a5193dd416fe2a9f5539b90d21f5fe3be84d3964731cb97fe681b3f8951bb094424b6f8ebd076e12a72ab9532e83b631b51b7cea00d2bcf1c9354144c3a70fb2116bb2864139ada4672ba91887f6d7bd15a391000d94e75709b4b5d88f0b9997fa04f6e3698b4af938c3085a9b3dae253d172ce3030303030303030303030303030303030303131313131313131313131313131313131313232323232323232323232323232323232323333333333333333333333333333333333333434343434343434343434343434343434343535353535353535353535353535353535353636363636363636363636363636363636363737373737373737373737373737373737373838383838383838383838383838383838383939393939393939393939393939393939393a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f404040404040404040404040404040404040414141414141414141414141414141414141'
);
const SPEC_SUM341_WOTS = hexToBytes(
  '000004d7b2ba0f38f029619956d884b101948a78a79d24feb65f8497273062f30fc11b2fe02a48857bc4472235edd3902f9383f3e38b2b2c1a702dbb0f06bbc1ae91d860f46e2d46bae34346ec1e2f3bd8241a29b2e97fe63fa9d9c56e09801fb89c8598a7de42022bea4b6d50d933c3ab10937a942d107e6b83b4f96ccd5a72298b9e0dd0127d9b259daece2601ee13228489c9a3d76258e09e12ecff313f748413e31a6991737d610538c2e682956ebbfe9e60382b31eef55fd95c2c2fe2e57c8fb53261d03580861d7fe88862bcc04f288a1b2670aa5cc2c0d4da4d684f7189bc08f17c273ed3c01bf29542ff67206d8b24ecc1aa0d14ca2fdae9cb1f979680165f0b6bef9e36f0bd2e030c2f1f856fe40b23c70942ce4529d22211aefd98b35c5c0ec6a57a055ff984f40733bf6229c8632681afd05917e2059fa21c12569c2e0011c4ca676d017026f05a94eceb8ef236c394b0b9241d46df0dafc4715d9b08101603d3f7084c273ed7d26d597f692899357a1d0a7af7e1bef68eb29eafae0fc155ae556b42493111f2d6a58ddbca7d47949f3610f3b73df3878eb76f6eb56915e115bd9ca2b5cfa4928bf24737233b9bbbcd65ebbe646a2e9ee6ad76cac3dcdd194e1703ea0b725f258700e2e6948e8526dcbdac5989fe280c6e23015a51da5e0015c42b08e998ca4cdf592a8caf47686088ef1e252494a1571e624e5219d4e1b9ba1f55e606b523bb47abd26fdd2417713fb10f950a9e55c4deb45b5795c768a8d1540180bd86959813802becf6fa68d2fde080d924f1f59f0d27ee32aa60fea2b597b078d3c7f5e5484855a38481315424d6ae2ba64154ba63756976e6467eb2aca9b0014fc729c04da50e089d2fd14e63a54f1351cfdf24416a4db55e1c64778bb277feb7939ed6'
);
const SPEC_ROOT_BIT_PK = hexToBytes(
  '000102030405060708090a0b0c0d0e0f1011e9420a352a0da6382be6bac07d089075f590'
);
const SPEC_ROOT_BIT_SIG = hexToBytes(
  '000000000000000000000000000000029f480dc6eaa177aa6de6aed5c29d2a73e76835a04fb0a2d5db53de668f0cba914ef84383598566c6df5d794ca1330333c3b5b6d2716ce44757917c84a6bd790978067b0620f74d47eeaa680e428cdda38f5496c59d067ec3dfa923c366972364bcb317ebeea9ca87ddcce4fd99ddd4a95ff63763a4c6eb9a4ffd05c22d8eb4c94ea912d2103094a0619c3b9d3ae7f90cbdd4dcc6164f99c3639ef16fbe4c59a8e6c4b22071e670be29d5e8e0d1d334a7f4cd89b16aefb5ab508e519346377f7ea746a21b37096aecbfbe90f52fe03d68f4d0fcaf17505897d9e92558d99dfaedd967c751be911cdbd80e0d7691493ef464688d95c83378939ca78a63faa5b7ce1aecc2a59defc245f43c0b2f118f229ef4f249f459f3d1dc6367393c7fc0d31d21ee448fad43227c7859a1ceb718901c35713c71a4eb353aecca855cde65a31018b644e015d9c9dce1255330cec25c4495b707e95413d91dc89f86448879f8f029434e872ab6ee6821a51470615a319acec0f1d3b045618389921ae8d5328d6b46f11a203e05e99d9276398d2453a3e64407fd9912486fb2d58092f65013fb189b148b199fbc003419aa30ad9d83e89d1674b4f3053f153f652779c8e2ad99e591b3dbf4af80e986bfe0405b0d3007f6311e2aad7626475465e6bb2677789c8b5bd273e091a1fc8a191bd9ba6c6db9d0ad173a6dfb8b49a67b1e430ebca10ab79de0e083e5fb6d7db9681f2aa9550bde15b4e6e4857784c71faf762a1f64f77b27f8d3e09ec51a931f965f367f233be285fce14cac6556af747e8b81bde68ed7c15e3aded298ca6e2c18fb8b6db49d3b5d4374e3a67f31b246cc3ccb28dad94a5b767f6daa1d908f10955b0a925201c7f8c66c311af685b66101940fb7bc030443195a544bdcd66c756d1d2521249ee1a8a3db75fb9c76461be255983d3cf76651546cab8698282cd6f860a4347188f2015aadec859fc6d6dd12314d0393ffd507f3c6cae1610afea627588575ae46490bddab06dbeb5533ba5c5fd85e4aedc8a030e6ec8533466f6d3a004df0a8bcf831af597e369329560fe38b363abc68de540a30c9434122af043d14c4f6fd90411576bfc3ec0e4591f28fa77e53dbf08f4b7af2d158ca7d28b82bce3c9137c70664c8272413695c95d4e1019cc49f3c6911f7087ba654ff607683783fecec23836bb77d881b32bac400e212bcaeb8da3477b84188b58c69f5367fdc1ef959d4783c3c1276cdfb4dc2db493a147849ed8fe70c52d5a5c3c5006b5ee1a4f4e723cca43e59a88746b740d77ec7c34ba55f4c0539c47f7ca8567a12f0eff247d11f25e3c68361f0567a4b082ee55e5ef375d880270b9ed42a1232bda8cd6c1abf7b2757bdbd2909d6799a19337bea01e41f88711dfff2516bb5233077d2546608a3e95a4974100f8af9b98688c8ac5c2f32fda8ee6fb7f53c888fb8cdbaf9d45a1688655877cac0c5bb5767a6b83f231ed544404d6d6e606e98d96391bdf76d56e85bccdcd9d5c75a4ef130aa5798ddf82ecec51873ad687c2d22c278915c1de48069a84c7fe5dfae07535f057061f3f8217870b9e6e2afd37eca7043e3b9e71eb268e9f5b384888ab98cb693ccf76114ca9e34706c6fa67cb699ec0874c8782152bed96fd0c782ac2025b1dd7b43047bbaf68fbe049cf8be0d7f4af7dca35aeba412e4fb68d238e26afc15b5426bf8a2531b8764619a4e669be0d5262e14f50b1dd0be3956f667d769b4b6812b53408ca79fe58613b2358b896f6de6a0917db08362a53e67cb6e78d67a1e10880d10c2b3d932ae72ac0e040e24027e979c1511bd9a6b1fa7842c1e3206747d070d66231c45a292f3ded3b5771afecdc7e9d65624e804fd8e58a745d6dba4b08282d1021fbceac8af1cd4605604be687c5ef4cf419e0e808da49095c5878509be8551304ea5fd1bbb2b1cab5b5a0148dc035f9b012bc7fd97d0e03d334d4ba3a1891b6db73942912bcc7a70b2cf440d426337eb7ba89f69ce73928b79263df1aae53a17b67994b90b675345644bc96ec990e855021e701a5d28ea1a4350fb9a1f0549b52313387e578e453def881d724222bb5be7d9a17e812fa9e1decfeddfc29972e29a72eb563ae2d3f60587a4b6bdfaafa7428c59b62ce9ed7ed8166d8032677aad146737806480ea4bcbcd1ebbcc3d982056f669783b34264501f628e79751ba02f6d061beb86575259679afb6a9f4f689f5396b94a6274861bcdd516408f17dd59df34031512178120980ceb9d8eec97b6d09c5238848df8e0c4fbe98255af08a77740c9f1937b218a8ab2005f54c5aa46e6e54dc2f258859da4cbcc4b08cefc0f195f87fe92341f1145ae86e1b7bf4b01aa85815d685c31a7f406a4c2a527c12c231e50b613746bf95b9af906935a004e98e7d2ba8b19d4dbff8f0cf8e5cd5e62c9f47fa47dbe95b1694b34245ec2f2dbf17c9199eb4575b1f4c9bc5df06bb9dce864149a823d51a12006c2fb582e2ca229b0bd1900069a1c1b6524271b2f6ff30cc4aa575fc497cec07761566c088c51eb6f447c483b63580634d10c2b5750d651b35799bdb078ca9dda3588e990a720b347b377f3d99342345b03e4af281f5729ac871b4096d16e4dbbc440eb6333f681864582a6529d0bc072342fb71d74cbe4180e7f50fefca8bf5e512175e650c43aeb31842965f3169b8d4c1be3eb38f21bc360e0d91850152e7a55237e39bd8b012d99fc7d2748ffed2ff461234b79dc7594dc90f1727533b134d7a95bbcf72f775e2d0d68e9fa6d96b25b535f3fbe1d471792b782e1f578583f7b38463ee6982472e94c74480f1536b7bad131175a30b30e206522a0976550b25d41ef7511ae86d914f84bdcb78158f059e2f232dad443c0e9b7a771828e1352e1a0db6962e2a6b764bce7b518c65930f252b3e79cbf4473c2df781de906332b0fcfd0897e08ad909d3a783586ea29259e7a491623a12a9aeb169cad454e06bf74ce51e04557cc014db8f6af57ec719c90d97fb7ed7b06b4a2c4f79618cf4f639998e806d1677f79ed1fee449d2ded95308fccbf07b93d48c7ba900441fcf49a520a6702fda8ca2541e15f51092c5aa93c84ec33ed55399e9db23e998434725014680318cf44929a99c2c09b0f6836bc27e939279bd82005d4aedaaaf7a9c00ee5f6b19101f9a4064b84f691b58e00abf106a91d46a519bfb4afbbc158ec1860a57ba9f3e02f6eb151d97507558bd9607a55edd17fce6f76eaf90083298eeb5ed18e4f3c2734b097f1fe1d232f2036c33699760198f87fd601cfcbfcbcb4ae93d58cbdcc6dabff25dc6352eda2724123b3bb03bf3982f6abe50c609c07606971881b9fc1140ba180ce3d1901497a0b00a5caf635167f59901b51d8872ac738ed14f598023107e3b44df3445f90ad21ce079a19ae80494e117f5e37f00ce4ab06adb13944921474ef34d9de28bee4b496d3a972170a0017248cbc6818f685b54b9a70d9f1adff61f811a7e16d1241f65edf5ee935a57ffadb341bb274ae6b3ed01587e74fd946c64b5addfde0cdfcbd29d4fd686da8d0341ceeb24a23ca2ce672fc0a8d2ab031fb0a8bfe44f1c75dc626b631868f42e944c5496955c336a753492d913a1717a49f301a37b0d9ef74c0d9acaf42a2006f514494dc37515fc796baafeb46ba38cb633d1845511a8f030aa985c3dd8d043250a6695f9263c85ab90365c72c5652ca07a6aaca4cab252d13598a99e6dc5425fd10b78dde98ce47856356ce9230fa3dba9f96f0996c51ee2c46404f249a3e40f053c2c59b9fe6eeef344f33282f2582126039216749198b9f8b3d837e77129032cf4b4d49cfac419ce64d56e3d54b8ef28480f0f22584bb1f444ab306756405adbffe3f468ebcef3ced9b086705e06819c0348fc1f477639290a21149ddebd4b49ae023cd16d2da58554020ecc3c19e9dd0626a1c53ad0fe15699f2a62044f38929ffeb3df9a4614617a5f30007f428c33eb8329ee09f743f2c885cdbe2a070c302707a80902cde6a1888025ba9a2fe7ebe29c67e7afaa2564a73587b6aba06202a14a43409fb6154a621ae22694516a24bafe7a5f3d9871c687f00936c1835354db7135014c174d3175f689a4eb764ea080b6a670f564dc44d2c79ec8bac7256c6d1009e007f37dff8faecc0593f2d578229f0a97884d7d86e7bdecf54dab6b4f85391e4079cd32988c03a373da3bb7e5ac24e0279225299248963555ec946949aeccec294dca2bb4a3808999b2440e7bd6847e69b72724f8742f048073a1d2bd746c9715cd5033b413c45b404bccca51a4eb7e54695a3e3314ea2d50c10fccfddb4418873dfc559d51ea429d2dd1278726cc57fe62a2b30292dc181fa5e27db52b759e9a96fabbf5d379fb70aab6ee267732dc6942e4ffb47a0d0875c1ce09b33cd5306978ec3a271dd020b04187d754ce8b6003dbec968809b9edbb3816c1ed79420000095ebd62473cb45087a7e1d1f016802155e9af7d3d4739cf8bec3d50347fde5630461e08d5961e1ace361175e29383af5403171cc064dc33ce370eb5e4bca62739798fa751f7d5e19b2e0f6c8ba41a56f335f11cb5324f5285cac83be305ef2c4b86e8102de25cae82e78bf233d21d09392d699e3dc9b9c19344912a3e44f4e57d921789716dc68320581d4843d1fd8f8c17a09ec4fe188704eb7e82e3242567202de7e8706143841722be8dddb8eabecee3c874797d9e6147c5d8045a142419a7df75feb52a51e0a17b95635110399046968d7ffb0d5c0ce30a18e3aa003a5718ec67f501ed9457031ca80b40c203468c920001d9bfa0b2c254e0126286462e5c1c289675e77dab8d20ecb616d553c0a7fa8e4b8894f42bab9c63bd5699feac4de0c22a0735662ea1995e47e506371a258d9c770b8c4ad3996dd8ffb294807e86f8dbbfaa043ede30bba3730207c6c385c22c8de2594cb7ba672dcadb926caba23841632cadcc7cca66dd5241549a1995a26e6748238db0b0024141d5400102a70215f0b3301b1498048ef6bfb060dc8f468f7a171d16f235597f2e9ec35b73cde06b935be5d0009971bac5fab92b7be93337bd6364388aa729b84a0469a6d2cc517518d16ff06fa8a9b7a73b1c0265d224bbfdba343298ac2b9df06c08584acbf6487cfad58df066248737636bc1474179eac8b5407363d1b163973266df7b0c9bb2bbe973e0641f98ecea9d9fa0a9543125944ee251c1f9af1acb80bd44234f2f3c4c4a7892615701ca5b0761c12ab4bfe28076cdc0f06de1f809c51ca6a38c116418c837485fef0611a23f343ca1c3e649c6125758979219dfba57760f05ae7e134106b93d6e23e683316e5299864346c7d9ca8bfa3556876a7b6e65157b2c02ccff528ec927266a19932d931e64c99121e77641c8c59cd1142ca4682a4b8dc902c3d4d3339ba956a9dde4b227e7ac58efea8ae250e5c823b0de21753d677a76064b05e0e258465b33a1230744ead293f2aa0632e6d8f919816ef7af47a16a8f007200000bd7fd30a1fb74f3882bb624b4229204424899b08b4869c9bb4b8f9cecb5ae5b39b8d33535b70a21141beb5d7584d7a8a6665b2ff85fe35bc3da35eed980129c46305adba5b3c50f387101b7bc5c9f536e32ec6d136c643bd713eebe226fd6d50ae5f63b06d7e5b0904f21f3164f65c558b553a38190a6907d8b7eb9a44ddca0942cb99e47d02c85f0c7b8bd19759634bfca1c7018e214e3ec6d17ff14cb6c455da5cfd229b80f46cfb507ab5b3cd507a9629ac1e92feaa86e1026f5a73cc23eb1486f364b79aad3d7174e4e788c7d384e9400be287fb8709117f65625b59758f81e21bebc09a5f6ff50a06c88b7fe37cf6242273f049a7d0f5fdaec7dadf96addc65fdd347d8e621beba78df949a2d829ac6fa9b75cdce3bd68b3b73ee9b4c9d36630eb6aebb86a7f8d4c0ee67f4efbbd1b55d607b00fb75729e318af4efc95d0ba2519dc6652e2ed662fd81374b60da6665211bd4a687ac83eb421540aeac65bfc9bb44195831def5f10bd76a3dce83e3583186fe239feca4087b94b2edc9a16a19cfca5aee23b7387b3553640e06ff999eb59e6a0fdd2bd08c8fccf3d99ef3e9da2b1d1e3b525bff3d2bf88c5b458b515d1fc64e47064b68ee68f8584846782d8c35f6655210eff48076887c501389e728eafcf89de2d128afb67a453e551d7227d70897854abd1325bb121c0815156003d4732a514a8c3281f3cf3eeb1c44afde78f3dcf9873e138fd8fd3380e60da84cea96369d4f0ef0482210f1dd1e73fd61a2b77fc891ed9214a7f010d4510af0b809035786fe98aa95c848be1c63606fac8d849485b850eaa92f3d9e6c70f5d38d6ee4e6f24c4afc6389274782bfecf6ea9f0b0666d6a519ed377221fde7914a82b1641446a19f84275f26e85da4416d6b2fc01a2a2494fdf7d38018f54569b50e989b430820917f5053bdd220be0e8aaf977f06a6fc78126583792cff3f017fe3f0530cb89277cc2e0b0f05c4e6961e47099f6d7dd7858743da4ab48ea01c6a14200df379f39d02ca560c1630042c84b498000000172c6b2585e8c7e244077506d69b6da37d4119bc4f84f9c03486526bcc8e1953e6a9efede19c29b9da56467ef4ac3dee1ea988296f453d67130d0e86b3c8049392c08be5144110729bc4bc2e546475bcf9e15ec76c15777222be8b24f0652902d914b673402d4a32f37a45f6d34e3e824728b1a186dfba030320292f0768eef33e023dd75e15e0d774bd4ad47640014321e6f5da1d465a0df3f1aee3072bdfcf0597fd9de91a9efca05d00d6c425f63ea02541e2407aa1962394eae9e1e5eef616f9b2fce6c68039142ae13b29c84529d4bb8e73bef474885d5eb35b54d87abd0980f928bdbbf24c48ee76b565322918bd17250ea74587726dae845b25b9c7a4e3877525656304d6dc1884d2cb2b731057c958f87afd97ad3d563bbafc35838b6e4eeb4e2ae763465e33694c16c43f45e0230ec25bdb45b933241ff71875eda7bafdade8c37720fd385c8fa07f3b48fba1224ed4a4233f1a1df390a25a99e839e0eff43ae37ecd88628b4d96e5796b72ea255e51cbccd6fdd3b10ace9dfeccff2ce6e180954d675d34d997256995723e5c1c576e83eff38d11f6b13ccff09e0cd8f574bf8aab31d276dc10ccf7287049b654b6cffeaae791fa1495e86365dc90291a6840ac597666831967c7042d9195e43fd8255b075c0e392d118ebfa4923f94a3d09fed05e4d993c1d91dc69f7c7d74b2d665492d2ac744b5d728ec6e41f179b90678c85f430a2961744fc399ea31cfe4256b1c23a5193dd416fe2a9f5539b90d21f5fe3be84d3964731cb97fe681b3f8951bb094424b6f8ebd076e12a72ab9532e83b631b51b7cea00d2bcf1c9354144c3a70fb2116bb2864139ada4672ba91887f6d7bd15a391000d94e75709b4b5d88f0b9997fa04f6e3698b4af938c3085a9b3dae253d172ce3030303030303030303030303030303030303131313131313131313131313131313131313232323232323232323232323232323232323333333333333333333333333333333333333434343434343434343434343434343434343535353535353535353535353535353535353636363636363636363636363636363636363737373737373737373737373737373737373838383838383838383838383838383838383939393939393939393939393939393939393a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f404040404040404040404040404040404040414141414141414141414141414141414141'
);

describe('leanSPHINCS', () => {
  describe('parameters and frozen exports', () => {
    it('exposes exact normative lengths and limits', () => {
      eql(N, 18);
      eql(LAYERS, [5, 5, 18]);
      eql(K, 16);
      eql(A, 10);
      eql(V, 36);
      eql(W, 16);
      eql(T, 340);
      eql(MSG_LEN, 36);
      eql(SIG_LEN, 5646);
      eql(TAG, utf8ToBytes('leanSPHINCS'));
      eql(CONTEXT, utf8ToBytes('leanSPHINCS:n18:h5.5.18:k16a10w16v36T340'));
      eql(FRAME.length, 42);
      eql(FRAME[0], 0x00);
      eql(FRAME[1], 0x28);

      eql(lean_sphincs_standard.info, { type: 'lean-sphincs', profile: 'standard' });
      eql(lean_sphincs_standard.lengths, {
        seed: 32,
        publicKey: 36,
        secretKey: 37090,
        signature: 5646,
        message: 36,
      });
      eql(lean_sphincs_standard.maxSignatures, 340_000);

      eql(lean_sphincs_automated.info, { type: 'lean-sphincs', profile: 'automated' });
      eql(lean_sphincs_automated.lengths, {
        seed: 32,
        publicKey: 36,
        secretKey: 9437266,
        signature: 5646,
        message: 36,
      });
      eql(lean_sphincs_automated.maxSignatures, 32_610_000);

      for (const s of [lean_sphincs_standard, lean_sphincs_automated]) {
        ok(Object.isFrozen(s));
        ok(Object.isFrozen(s.info));
        ok(Object.isFrozen(s.lengths));
      }
    });
  });

  describe('ctx hash helpers parity vs textbook @noble/hashes', () => {
    it('matches keccak_256 and shake256 across ctx helpers with offset/canary checks', () => {
      const rnd = makeRng('lean-sphincs-ctx');
      const P = rngBytes(rnd, N);
      const S = rngBytes(rnd, 32);
      const prf = rngBytes(rnd, 32);
      const root = rngBytes(rnd, N);
      const R = rngBytes(rnd, N);
      const msg = rngBytes(rnd, MSG_LEN);
      const ctx = createCtx(P, S);
      try {
        const adrs = new Uint8Array(22);

        // secretsInto (SURROGATE=144, WOTS_PRF=648, FORS_PRF=18432, and rate boundaries)
        for (const outLen of [0, 1, 50, 135, 136, 137, 144, 648, 18432]) {
          writeAdrsAt(adrs, 0, 2, 0x7fffff, AddressType.FORS_PRF, 0x3ffff, 10, 0x12345678);
          const outS = new Uint8Array(outLen);
          ctx.secretsInto(outS, 2, 0x7fffff, AddressType.FORS_PRF, 0x3ffff, 10, 0x12345678);
          eql(outS, shake256(concatBytes(P, adrs, S), { dkLen: outLen }));
        }

        // treeNodeInto (non-zero offsets, poisoned neighbors, and in-place aliasing)
        const left = rngBytes(rnd, N);
        const right = rngBytes(rnd, N);
        writeAdrsAt(adrs, 0, 2, 0x12345, AddressType.TREE, 0, 7, 0x1ffff);
        const wantNode = keccak_256(concatBytes(P, adrs, left, right)).subarray(0, N);
        const outNode = new Uint8Array(3 * N).fill(0x5a);
        ctx.treeNodeInto(outNode, N, 2, 0x12345, 7, 0x1ffff, left, 0, right, 0);
        eql([outNode[N - 1], outNode[2 * N]], [0x5a, 0x5a]);
        eql(outNode.subarray(N, 2 * N), wantNode);

        const aliasL = left.slice();
        ctx.treeNodeInto(aliasL, 0, 2, 0x12345, 7, 0x1ffff, aliasL, 0, right, 0);
        eql(aliasL, wantNode);
        const aliasR = right.slice();
        ctx.treeNodeInto(aliasR, 0, 2, 0x12345, 7, 0x1ffff, left, 0, aliasR, 0);
        eql(aliasR, wantNode);

        // prfMsgInto
        const r0 = new Uint8Array(N);
        prfMsgInto(r0, prf, P, msg);
        eql(r0, keccak_256(concatBytes(prf, P, FRAME, msg)).subarray(0, N));

        // digestMessage
        const indices = new Uint16Array(K);
        const idx = digestMessage(R, P, root, msg, indices);
        const d = keccak_256(concatBytes(R, P, root, FRAME, msg));
        const wantTree0 = ((d[20] & 0x7f) << 16) | (d[21] << 8) | d[22];
        const wantLeaf0 = d[23] & 0x1f;
        eql(idx, ((wantTree0 << 5) | wantLeaf0) >>> 0);
        // Check 16 10-bit FORS indices via BigInt bit slicing
        let bits = BigInt(0);
        for (let i = 0; i < 20; i++) bits = (bits << BigInt(8)) | BigInt(d[i]);
        for (let c = 0; c < K; c++) {
          const shift = BigInt(160 - A * (c + 1));
          eql(indices[c], Number((bits >> shift) & BigInt(0x3ff)));
        }
        eql(position(idx, 0), [wantTree0, wantLeaf0]);
        eql(position(idx, 1), [wantTree0 >>> 5, wantTree0 & 0x1f]);
        eql(position(idx, 2), [0, wantTree0 >>> 5]);

        // wotsDigitsSum
        const M = rngBytes(rnd, N);
        const counter = 0x12345678;
        const cBytes = Uint8Array.of(0x12, 0x34, 0x56, 0x78);
        writeAdrsAt(adrs, 0, 1, 0x2345, AddressType.ENCODING, 19, 0, 0);
        const dh = keccak_256(concatBytes(P, adrs, M, cBytes));
        let wantSum = 0;
        for (let i = 0; i < N; i++) wantSum += (dh[i] >>> 4) + (dh[i] & 0x0f);
        eql(ctx.wotsDigitsSum(1, 0x2345, 19, M, counter, null), wantSum);
      } finally {
        ctx.clean();
      }
    });
  });

  describe('normative Lean 4 Spec.lean vectors', () => {
    const seed = ramp(32, 0x80);
    const message = ramp(36, 0xa0);

    it('matches all intermediate derivations, keygen, sign, and verify for standard profile', () => {
      const wantP = hexToBytes('44912ee3d24337b15f6a4a72f5a7660a5249');
      const wantPrf = hexToBytes(
        '89f1985296e949e2cd2783c6ead777b8769ece6e0eb048610f24ea5ec9563a55'
      );
      const wantRoot = hexToBytes('8f47d487be44cb276ae40de787f98b48a2d3');
      const wantPk = hexToBytes(
        '44912ee3d24337b15f6a4a72f5a7660a52498f47d487be44cb276ae40de787f98b48a2d3'
      );
      const wantKeptRoot = hexToBytes('a10a3b0e279796ea5eb9f4977d8c250abfe8');
      const wantSurrogates = hexToBytes(
        'b03aee7d7bc132c8d30ea75bae35091633f8' +
          '2b89531db8ff40d6af607349f12a9c50fd6f' +
          '0ec50823c5d1b0130446e06a3782236f4b73' +
          'ad0beff6d59174d718b0369c00554dd3992f' +
          '94fc507bb5f8b43d0371660a0867772faf45' +
          'c5016e52d79a8274f2eff4c67c5ef13c616b' +
          '5c933ac5274ba099b6cd76ba4303c100abac' +
          '594599ea0daddd3a29dd2680c977823dc0b0'
      );

      // Check individual leaf wotsPk(2, 0, 0) and wotsPk(2, 0, 1023)
      const ctx = createCtx(wantP, seed);
      const wotsBuf = new Uint8Array(V * N);
      const leafOut = new Uint8Array(N);
      try {
        ctx.secretsInto(wotsBuf, 2, 0, AddressType.WOTS_PRF, 0, 0, 0);
        eql(wotsBuf.subarray(0, N), hexToBytes('17b9a5ceeeac399574f3d02b7108b19d3eb2'));

        ctx.wotsPkInto(leafOut, 0, 2, 0, 0);
        eql(leafOut, hexToBytes('e000a8268afc25e89d2dfd971bfd840fa1b5'));

        ctx.wotsPkInto(leafOut, 0, 2, 0, 1023);
        eql(leafOut, hexToBytes('8828d49ff38233509258f446181093684bee'));

        // Check R0 derivation
        const r0 = new Uint8Array(N);
        prfMsgInto(r0, wantPrf, wantP, message);
        eql(r0, hexToBytes('7ae0291285c9a798a61f90bf65f48c9ad05b'));
      } finally {
        ctx.clean();
      }

      // Full keygen
      const { publicKey, secretKey } = lean_sphincs_standard.keygen(seed);
      eql(publicKey, wantPk);
      eql(lean_sphincs_standard.getPublicKey(secretKey), wantPk);
      // Verify secretKey internal fields
      eql(secretKey.subarray(0, 32), seed);
      eql(secretKey.subarray(32, 64), wantPrf);
      eql(secretKey.subarray(64, 82), wantP);
      eql(secretKey.subarray(82, 100), wantRoot);
      // keptRoot is the last node of kept (index 2046)
      eql(secretKey.subarray(100 + 2046 * N, 100 + 2047 * N), wantKeptRoot);
      eql(secretKey.subarray(100 + 2047 * N), wantSurrogates);

      // Full sign -> exact byte-for-byte match with Spec.lean `signature`
      const sig = lean_sphincs_standard.sign(message, secretKey);
      eql(sig.length, SIG_LEN);
      eql(sig.subarray(0, N), hexToBytes('7ae0291285c9a798a61f90bf65f48c9ad08f'));
      eql(sig.subarray(SIG_LEN - 8 * N), wantSurrogates);
      eql(sha256Hex(sig), 'c4695ca32e892dea01f77d1535bed0482204c3f65590545935a49e7d98fbca85');

      // Verify (both profiles share identical profile-independent verifier)
      eql(lean_sphincs_standard.verify(sig, message, publicKey), true);
      eql(lean_sphincs_automated.verify(sig, message, publicKey), true);

      // Reversed message and last-bit flip must fail
      eql(lean_sphincs_standard.verify(sig, message.slice().reverse(), publicKey), false);
      const badSig = sig.slice();
      badSig[badSig.length - 1] ^= 1;
      eql(lean_sphincs_standard.verify(badSig, message, publicKey), false);
    });

    it('verifies top-leaf 2^18 - 1 vector and rejects digit sum 341 & flipped root bit', () => {
      eql(SPEC_HIGH_SIG.length, SIG_LEN);
      // Confirm index is 0xffffe21 (every bit of top leaf 2^18 - 1 is set)
      const idx = digestMessage(
        SPEC_HIGH_SIG.subarray(0, N),
        SPEC_HIGH_PK.subarray(0, N),
        SPEC_HIGH_PK.subarray(N),
        message,
        null
      );
      eql(idx, 0xffffe21);
      eql(position(idx, 2), [0, (1 << 18) - 1]);

      // Valid high-leaf signature accepted by both profile verifiers
      eql(lean_sphincs_standard.verify(SPEC_HIGH_SIG, message, SPEC_HIGH_PK), true);
      eql(lean_sphincs_automated.verify(SPEC_HIGH_SIG, message, SPEC_HIGH_PK), true);

      // Digit sum 341 at layer 1 rejected (only sum check rejects it)
      const layer1Off = N + K * (A + 1) * N + (4 + V * N + 5 * N);
      const sum341Sig = SPEC_HIGH_SIG.slice();
      sum341Sig.set(SPEC_SUM341_WOTS, layer1Off);
      notEql(sum341Sig, SPEC_HIGH_SIG);
      eql(lean_sphincs_standard.verify(sum341Sig, message, SPEC_HIGH_PK), false);

      // Root 1-bit-flipped signature rejected (only final root comparison rejects it)
      eql(lean_sphincs_standard.verify(SPEC_ROOT_BIT_SIG, message, SPEC_ROOT_BIT_PK), false);
    });
  });

  describe('EVM / Python reference vectors (LeanSphincs.t.sol)', () => {
    it('reproduces python_key0_0, python_key0_1, python_key1_2, python_key1_3 byte-for-byte', () => {
      const cases = [
        {
          seedByte: 9,
          wantPk: '81bb540acd7d0f1cbe22541a629baac7dfab8050723f30790d0a7f2f3896bea66adaf442',
          msgs: [
            {
              j: 0,
              wantSigSha256: '15372074798f2f30ef33ac27595a360b0b418336bb897f98d3b24a5bc4d3f5f9',
            },
            {
              j: 1,
              wantSigSha256: '7801dad443bb1fd7db685071ddf10c2bd163bed6f36509be1add7613ed5fea37',
            },
          ],
        },
        {
          seedByte: 7,
          wantPk: 'f2259c2f87238396ee6b84d2e184d898a6d83cf9d3b8e3a1eb6417a89ce16198cefa16f4',
          msgs: [
            {
              j: 2,
              wantSigSha256: '50585583dff8baf4a266800d034b4fb21861a8d7311acaeb088164373723cc10',
            },
            {
              j: 3,
              wantSigSha256: 'faac88796fdbde1ba4395b523ec426cec130f0b1ef96eb3b4aa8559982068d76',
            },
          ],
        },
      ];

      for (const c of cases) {
        const seed = new Uint8Array(32).fill(c.seedByte);
        const { publicKey, secretKey } = lean_sphincs_standard.keygen(seed);
        eql(bytesToHex(publicKey), c.wantPk);
        for (const mCase of c.msgs) {
          const msg = evmMessage('message', Uint8Array.of(mCase.j));
          const sig = lean_sphincs_standard.sign(msg, secretKey);
          eql(sha256Hex(sig), mCase.wantSigSha256);
          eql(lean_sphincs_standard.verify(sig, msg, publicKey), true);
        }
      }

      // Reproduce python_sum_below (T-1 = 339) and python_sum_above (T+1 = 341) from LeanSphincs.t.sol
      const seed1 = new Uint8Array(32).fill(7);
      const { publicKey: pk1, secretKey: sk1 } = lean_sphincs_standard.keygen(seed1);
      const msg3 = evmMessage('message', Uint8Array.of(3));
      const sig3 = lean_sphincs_standard.sign(msg3, sk1);
      const P1 = pk1.subarray(0, N);
      const root1 = pk1.subarray(N);
      const ctx = createCtx(P1, seed1);
      const adrs = new Uint8Array(22);
      const indices = new Uint16Array(K);
      try {
        const idx = digestMessage(sig3.subarray(0, N), P1, root1, msg3, indices);
        const [tree0, leaf0] = position(idx, 0);
        const M0 = new Uint8Array(N);
        ctx.forsPkFromSigInto(M0, tree0, leaf0, indices, sig3, N);

        const starts = new Uint8Array(V * N);
        ctx.secretsInto(starts, 0, tree0, AddressType.WOTS_PRF, leaf0, 0, 0);

        const at0 = N + K * (A + 1) * N;
        const cur = new Uint8Array(N);
        for (const { target, wantSha } of [
          {
            target: T - 1,
            wantSha: '4724af412e83c15e828436bb02521265d9a29c7209c9d8a69e9d8d258207d7a5',
          },
          {
            target: T + 1,
            wantSha: '353363630fe4aa8a9ce0c32c4c56b98cc6364980a18f18c941c1dfe84c847af7',
          },
        ]) {
          writeAdrsAt(adrs, 0, 0, tree0, AddressType.ENCODING, leaf0, 0, 0);
          let c = 0;
          while (ctx.wotsDigitsSum(0, tree0, leaf0, M0, c, null) !== target) c++;
          const h = keccak_256(
            concatBytes(
              P1,
              adrs,
              M0,
              Uint8Array.of(c >>> 24, (c >>> 16) & 0xff, (c >>> 8) & 0xff, c & 0xff)
            )
          );
          const offSum = sig3.slice();
          offSum[at0] = c >>> 24;
          offSum[at0 + 1] = (c >>> 16) & 0xff;
          offSum[at0 + 2] = (c >>> 8) & 0xff;
          offSum[at0 + 3] = c & 0xff;
          writeAdrsAt(adrs, 0, 0, tree0, AddressType.CHAIN, leaf0, 0, 0);
          for (let i = 0; i < V; i++) {
            const d = i % 2 === 0 ? h[i >>> 1] >>> 4 : h[i >>> 1] & 0x0f;
            adrs[17] = i;
            cur.set(starts.subarray(i * N, (i + 1) * N));
            for (let j = 0; j < d; j++) {
              adrs[21] = j;
              cur.set(keccak_256(concatBytes(P1, adrs, cur)).subarray(0, N));
            }
            offSum.set(cur, at0 + 4 + i * N);
          }
          eql(sha256Hex(offSum), wantSha);
          eql(lean_sphincs_standard.verify(offSum, msg3, pk1), false);
        }
      } finally {
        ctx.clean();
      }
    });
  });

  describe('tampering, profiles, API safety, and input validation', () => {
    it('rejects bit flips across every region of signature, public key, and message', () => {
      const seed = new Uint8Array(32).fill(0x42);
      const msg = ramp(36, 1);
      const { publicKey, secretKey } = lean_sphincs_standard.keygen(seed);
      const sig = lean_sphincs_standard.sign(msg, secretKey);
      eql(lean_sphincs_standard.verify(sig, msg, publicKey), true);

      // Flip bits in R, FORS secret, FORS auth path, each layer's WOTS counter, WOTS chain,
      // lower tree auth paths, kept top-tree auth path, and surrogates.
      const offsets = [
        0, // R start
        17, // R end
        18, // FORS tree 0 secret
        36, // FORS tree 0 auth path
        18 + 15 * 198, // FORS tree 15 secret
        3185, // FORS end
        3186, // layer 0 WOTS counter
        3190, // layer 0 WOTS chain 0
        3838, // layer 0 auth path
        3928, // layer 1 WOTS counter
        3932, // layer 1 WOTS chain 0
        4580, // layer 1 auth path
        4670, // layer 2 WOTS counter
        4674, // layer 2 WOTS chain 0
        5322, // layer 2 kept path start
        5322 + 10 * 18, // layer 2 surrogate 0
        SIG_LEN - 1, // layer 2 last surrogate byte
      ];
      for (const off of offsets) {
        const bad = sig.slice();
        bad[off] ^= 0x80;
        eql(lean_sphincs_standard.verify(bad, msg, publicKey), false, `sig bit flip at ${off}`);
      }

      // Flip bits in P, root, and message
      for (const off of [0, 17, 18, 35]) {
        const badPk = publicKey.slice();
        badPk[off] ^= 1;
        eql(lean_sphincs_standard.verify(sig, msg, badPk), false, `pk bit flip at ${off}`);
        const badMsg = msg.slice();
        badMsg[off] ^= 1;
        eql(lean_sphincs_standard.verify(sig, badMsg, publicKey), false, `msg bit flip at ${off}`);
      }
    });

    it('supports random keygen, determinism, custom small-b profile, and zero-surrogate path', () => {
      // Random keygen (no seed)
      const { publicKey, secretKey } = lean_sphincs_standard.keygen();
      const msg = ramp(36, 7);
      const sig1 = lean_sphincs_standard.sign(msg, secretKey);
      const sig2 = lean_sphincs_standard.sign(msg, secretKey);
      eql(sig1, sig2); // strictly deterministic
      eql(lean_sphincs_standard.verify(sig1, msg, publicKey), true);

      // Small profile b=2 exercises kept subtree & 16 surrogates quickly
      const small = createLeanSphincs('standard', 2, 100);
      const seed = ramp(32, 0x11);
      const kSmall = small.keygen(seed);
      const sigSmall = small.sign(msg, kSmall.secretKey);
      eql(lean_sphincs_standard.verify(sigSmall, msg, kSmall.publicKey), true);
      eql(lean_sphincs_automated.verify(sigSmall, msg, kSmall.publicKey), true);
      // Different profile b yields different public key from the same seed
      notEql(kSmall.publicKey, lean_sphincs_standard.keygen(seed).publicKey);
    });

    it('preserves input immutability, output ownership, and SharedArrayBuffer safety', () => {
      const seed = ramp(32, 0x33);
      const msg = ramp(36, 0x55);
      const seedSnap = seed.slice();
      const msgSnap = msg.slice();

      const { publicKey, secretKey } = lean_sphincs_standard.keygen(sharedInput(seed));
      eql(seed, seedSnap);
      eql(publicKey.byteOffset, 0);
      eql(publicKey.buffer.byteLength, 36);
      eql(secretKey.byteOffset, 0);
      eql(secretKey.buffer.byteLength, 37090);

      const skSnap = secretKey.slice();
      const pkFromSk = lean_sphincs_standard.getPublicKey(sharedInput(secretKey));
      eql(pkFromSk, publicKey);
      ok(pkFromSk.buffer !== secretKey.buffer);
      eql(secretKey, skSnap);

      const sig = lean_sphincs_standard.sign(sharedInput(msg), sharedInput(secretKey));
      eql(msg, msgSnap);
      eql(secretKey, skSnap);
      eql(sig.byteOffset, 0);
      eql(sig.buffer.byteLength, SIG_LEN);
      ok(sig.buffer !== secretKey.buffer);

      const sigSnap = sig.slice();
      const pkSnap = publicKey.slice();
      eql(
        lean_sphincs_standard.verify(sharedInput(sig), sharedInput(msg), sharedInput(publicKey)),
        true
      );
      eql(sig, sigSnap);
      eql(msg, msgSnap);
      eql(publicKey, pkSnap);
    });

    it('rejects invalid argument types and wrong byte lengths', () => {
      const seed = ramp(32);
      const msg = ramp(36);
      const { publicKey, secretKey } = lean_sphincs_standard.keygen(seed);
      const sig = lean_sphincs_standard.sign(msg, secretKey);

      // Non-bytes -> TypeError
      for (const bad of [null, 'abc', 123, [], {}]) {
        throws(() => lean_sphincs_standard.keygen(bad as any), TypeError);
        throws(() => lean_sphincs_standard.getPublicKey(bad as any), TypeError);
        throws(() => lean_sphincs_standard.sign(bad as any, secretKey), TypeError);
        throws(() => lean_sphincs_standard.sign(msg, bad as any), TypeError);
        throws(() => lean_sphincs_standard.verify(bad as any, msg, publicKey), TypeError);
        throws(() => lean_sphincs_standard.verify(sig, bad as any, publicKey), TypeError);
        throws(() => lean_sphincs_standard.verify(sig, msg, bad as any), TypeError);
      }

      // Wrong lengths -> RangeError
      throws(() => lean_sphincs_standard.keygen(new Uint8Array(31)), RangeError);
      throws(() => lean_sphincs_standard.keygen(new Uint8Array(33)), RangeError);
      throws(() => lean_sphincs_standard.getPublicKey(new Uint8Array(37089)), RangeError);
      throws(() => lean_sphincs_standard.getPublicKey(new Uint8Array(37091)), RangeError);
      throws(() => lean_sphincs_standard.sign(new Uint8Array(35), secretKey), RangeError);
      throws(() => lean_sphincs_standard.sign(new Uint8Array(37), secretKey), RangeError);
      throws(() => lean_sphincs_standard.sign(msg, new Uint8Array(37089)), RangeError);
      throws(() => lean_sphincs_standard.verify(new Uint8Array(5645), msg, publicKey), RangeError);
      throws(() => lean_sphincs_standard.verify(new Uint8Array(5647), msg, publicKey), RangeError);
      throws(() => lean_sphincs_standard.verify(sig, new Uint8Array(35), publicKey), RangeError);
      throws(() => lean_sphincs_standard.verify(sig, new Uint8Array(37), publicKey), RangeError);
      throws(() => lean_sphincs_standard.verify(sig, msg, new Uint8Array(35)), RangeError);
      throws(() => lean_sphincs_standard.verify(sig, msg, new Uint8Array(37)), RangeError);
      // Passing a standard secretKey to automated must throw RangeError
      throws(() => lean_sphincs_automated.getPublicKey(secretKey), RangeError);
      throws(() => lean_sphincs_automated.sign(msg, secretKey), RangeError);
    });

    if (SLOW) {
      it('automated profile (b = 18) keygen, sign, and verify round-trip', () => {
        const seed = ramp(32, 0x80);
        const msg = ramp(36, 0xa0);
        const { publicKey, secretKey } = lean_sphincs_automated.keygen(seed);
        eql(secretKey.length, 9437266);
        eql(lean_sphincs_automated.getPublicKey(secretKey), publicKey);
        const sig = lean_sphincs_automated.sign(msg, secretKey);
        eql(lean_sphincs_automated.verify(sig, msg, publicKey), true);
        eql(lean_sphincs_standard.verify(sig, msg, publicKey), true);
      });
    }
  });
});

should.runWhen(import.meta.url);
