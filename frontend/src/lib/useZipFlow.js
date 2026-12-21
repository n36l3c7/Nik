import { useCallback } from 'react'
import { useArtifacts } from '../context/ArtifactContext.jsx'
import { useIncidents } from '../context/IncidentContext.jsx'
import { useNavigation } from '../context/NavigationContext.jsx'
import { useToast } from '../context/ToastContext.jsx'
import { EVIDENCE, RAR, UNZIP, WHOLE, ZIP, passwordAsked, unzippedText } from '../domain/zip.js'
import { upload } from '../services/api.js'
import { transfer } from './transfers.js'
import { useHostFileSender } from './useHostFileSender.js'
import { askZip, askZipPassword } from './zipQuestion.js'

/**
 * `offerZip(file, { incident, prefer, own, archive })`: ask what a zip (or, with `archive: 'rar'`, a RAR) is (lib/zipQuestion.js) and do it.
 *
 * - "Unzip" is done here: the zip goes to the server, which takes the files out and analyses each as what it
 *   is; when it answers that a password is needed (or that the one given is wrong) the person is asked for it
 *   and the zip is sent again. A toast says what was taken out, with a link to the zip and its files.
 * - "Host evidence" and "Keep the zip whole" are done here too (a collection through useHostFileSender, a sample
 *   of the incident or an analysis on its own), unless the caller names them in `own`: then the answer is
 *   returned for the caller to go on the way it already does.
 *
 * `incident` is `{ id, name }` of the incident the file is for, or null. Resolves with the answer the caller owns
 * ('evidence' | 'whole'), with 'done' when everything was done here, or with null when the person closed the question.
 */
export function useZipFlow() {
  const { showToast } = useToast()
  const { goTo } = useNavigation()
  const { refreshIncidents, retryActiveIncident, attachSample } = useIncidents()
  const { openArtifact, startAnalysis, refresh } = useArtifacts()
  const sendHostFile = useHostFileSender()

  const unzip = useCallback(
    async (file, incident, archive) => {
      let password = ''
      const verb = archive === RAR ? 'Extracting' : 'Unzipping'
      for (;;) {
        try {
          const fields = { ...(incident ? { incident: incident.id } : {}), ...(password ? { password } : {}) }
          const result = await transfer(`${verb} ${file.name}`, (onProgress) =>
            upload('/artifacts/archives', file, { fields, onProgress }),
          )
          refresh()
          if (incident) {
            // The incident holds new samples, e-mails and captures: the copy held here is read again.
            refreshIncidents()
            retryActiveIncident()
          }
          showToast({
            message: unzippedText(file.name, result, archive),
            duration: 12000,
            action: result.archive?.id
              ? {
                  label: `Open the ${archive === RAR ? 'archive' : 'zip'} and its files`,
                  run: () => openArtifact(result.archive.id),
                }
              : undefined,
          })
          return true
        } catch (failure) {
          const asked = passwordAsked(failure)
          if (!asked) {
            showToast({
              message: `${file.name}: ${failure?.message || `The ${archive === RAR ? 'archive' : 'zip'} could not be opened.`}`,
              duration: 12000,
            })
            return false
          }
          password = await askZipPassword({ file, wrong: asked === 'wrong' })
          if (!password) return false
        }
      }
    },
    [showToast, openArtifact, refresh, refreshIncidents, retryActiveIncident],
  )

  const whole = useCallback(
    async (file, incident) => {
      try {
        if (incident) {
          const result = await transfer(`Sending ${file.name}`, (onProgress) =>
            upload(`/incidents/${encodeURIComponent(incident.id)}/samples`, file, { onProgress }),
          )
          attachSample(incident.id, result.sample)
          for (const carried of result.embedded ?? []) attachSample(incident.id, carried)
          showToast({
            message: `${file.name} is in Malware Analysis.`,
            action: { label: 'Open Malware Analysis', run: () => goTo('malware') },
          })
        } else {
          const artifact = await startAnalysis('file', file)
          openArtifact(artifact.id)
        }
      } catch (failure) {
        showToast({ message: `${file.name}: ${failure?.message || 'The file could not be sent.'}`, duration: 12000 })
      }
    },
    [attachSample, goTo, openArtifact, showToast, startAnalysis],
  )

  return useCallback(
    async (file, { incident = null, prefer = UNZIP, own = [], archive = ZIP } = {}) => {
      const answer = await askZip({ file, incidentName: incident?.name || incident?.id || '', prefer, archive })
      if (!answer) return null
      if (answer === UNZIP) {
        await unzip(file, incident, archive)
        return 'done'
      }
      if (own.includes(answer)) return answer
      if (answer === EVIDENCE) await sendHostFile(file, incident.id)
      else if (answer === WHOLE) await whole(file, incident)
      return 'done'
    },
    [unzip, whole, sendHostFile],
  )
}
