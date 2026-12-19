package org.example

import groovy.json.JsonOutput

/**
 * Testbed mock of an implicitly loaded build-platform library (research note section 6.2).
 * Pipelines use it WITHOUT @Library: "def buildProfile = new org.example.orbitbuild(this)".
 * Every call is recorded in .orbit-mock-trace.jsonl in the workspace (synthetic data only).
 */
class orbitbuild implements Serializable {
    private final def steps
    private final List<Map> recordedDeps = []
    private final List<Map> recordedUploads = []

    orbitbuild(def steps = null) {
        this.steps = steps
    }

    private void logMsg(String msg) {
        if (steps != null) { steps.echo(msg) } else { println(msg) }
    }

    private void appendTrace(String kind, Map args) {
        if (steps == null) { return }
        def entry = JsonOutput.toJson([kind: kind, args: args])
        def traceFile = '.orbit-mock-trace.jsonl'
        def existing = steps.fileExists(traceFile) ? steps.readFile(file: traceFile, encoding: 'UTF-8') : ''
        steps.writeFile(file: traceFile, text: existing + entry + '\n', encoding: 'UTF-8')
    }

    def addOrbitPackage(Map args = [:]) {
        logMsg("[mock-orbit] addOrbitPackage component=${args.component} version=${args.componentVersion} milestone=${args.milestone ?: 'RTQA'}")
        recordedDeps << ([source: 'OrbitPackage'] + args)
        appendTrace('addOrbitPackage', args)
        return [status: 'ok', resolvedBuild: args.buildNumber ?: '9001']
    }

    def addArtifactory(Map args = [:]) {
        logMsg("[mock-orbit] addArtifactory root=${args.root} files=${args.files} target=${args.target ?: 'zips/'}")
        recordedDeps << ([source: 'Artifactory'] + args)
        appendTrace('addArtifactory', args)
        return [status: 'ok']
    }

    def addGIT(Map args = [:]) {
        def resolvedSha = args.commit ?: '0123456789abcdef0123456789abcdef01234567'
        logMsg("[mock-orbit] addGIT project=${args.project} branch=${args.branch ?: 'main'} sha=${resolvedSha}")
        recordedDeps << ([source: 'GitSparse', sha: resolvedSha] + args)
        appendTrace('addGIT', args + [sha: resolvedSha])
        return [sha: resolvedSha]
    }

    def uploadToArtifactory(Map args = [:]) {
        logMsg("[mock-orbit] uploadToArtifactory type=${args.artifactType ?: 'Package'} includes=${args.includes}")
        recordedUploads << args
        appendTrace('uploadToArtifactory', args)
        return [uploaded: true]
    }

    def publishBuildInfo(Map args = [:]) {
        logMsg("[mock-orbit] publishBuildInfo deps=${recordedDeps.size()} uploads=${recordedUploads.size()}")
        appendTrace('publishBuildInfo', args + [depsCount: recordedDeps.size(), uploadsCount: recordedUploads.size()])
        return [published: true]
    }
}
