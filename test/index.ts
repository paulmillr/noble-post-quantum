import { should } from '@paulmillr/jsbt/test.js';
import './acvp.test.ts';
import './basic.test.ts';
import './falcon.test.ts';
import './hybrid.test.ts';
import './ml-dsa.test.ts';
import './ml-kem.test.ts';
import './property.test.ts';
import './slh-dsa-context.test.ts';
import './slh-dsa.test.ts';
import './webcrypto.test.ts';
import './wycheproof.test.ts';

should.runWhen(import.meta.url);
