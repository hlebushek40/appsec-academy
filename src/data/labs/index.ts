import type { VulnerabilityLab } from '../../types'
import { injectionLabs } from './injection'
import { accesscontrolLabs } from './access'
import { authenticationLabs } from './auth'
import { browsersecurityLabs } from './browser'
import { filesrequestsLabs } from './files'
import { apiprotocolsLabs } from './api'
import { businesslogicLabs } from './logic'
import { javascriptdataLabs } from './javascript'
import { configurationcryptoLabs } from './config'
import { infrastructuresupplychainLabs } from './infrastructure'

export const labs: VulnerabilityLab[] = [
  injectionLabs,
  accesscontrolLabs,
  authenticationLabs,
  browsersecurityLabs,
  filesrequestsLabs,
  apiprotocolsLabs,
  businesslogicLabs,
  javascriptdataLabs,
  configurationcryptoLabs,
  infrastructuresupplychainLabs
].flat().sort((a, b) => a.id - b.id)
