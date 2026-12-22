// WebAuthn JSON conversions for passkeys (ADR 0035): the server sends and
// expects base64url strings where the browser API uses binary buffers.
export function toBuffer(base64url) {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(base64url.length / 4) * 4, '=');
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}
export function toBase64url(buffer) {
    const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    let binary = '';
    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function descriptors(list) {
    return (Array.isArray(list) ? list : []).map((d) => ({
        type: 'public-key',
        id: toBuffer(d.id),
        ...(d.transports ? { transports: d.transports } : {}),
    }));
}
export function creationOptions(json) {
    const user = json['user'];
    return {
        ...json,
        challenge: toBuffer(String(json['challenge'])),
        user: { id: toBuffer(String(user['id'])), name: String(user['name']), displayName: String(user['displayName']) },
        excludeCredentials: descriptors(json['excludeCredentials']),
    };
}
export function requestOptions(json) {
    return {
        ...json,
        challenge: toBuffer(String(json['challenge'])),
        allowCredentials: descriptors(json['allowCredentials']),
    };
}
/** The browser's answer as the JSON the server deserialises. */
export function credentialJson(credential) {
    const response = credential.response;
    const body = { clientDataJSON: toBase64url(response.clientDataJSON) };
    if ('attestationObject' in response) {
        const attestation = response;
        body['attestationObject'] = toBase64url(attestation.attestationObject);
        body['transports'] = typeof attestation.getTransports === 'function' ? attestation.getTransports() : [];
    }
    else {
        const assertion = response;
        body['authenticatorData'] = toBase64url(assertion.authenticatorData);
        body['signature'] = toBase64url(assertion.signature);
        if (assertion.userHandle !== null) {
            body['userHandle'] = toBase64url(assertion.userHandle);
        }
    }
    return JSON.stringify({
        id: credential.id,
        rawId: toBase64url(credential.rawId),
        type: credential.type,
        response: body,
        clientExtensionResults: credential.getClientExtensionResults(),
    });
}
