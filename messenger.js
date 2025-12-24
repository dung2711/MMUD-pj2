'use strict'

/** ******* Imports ********/

import lib from './lib.js'
const { bufferToString, genRandomSalt, generateEG, computeDH, verifyWithECDSA, HMACtoAESKey, HMACtoHMACKey, HKDF, encryptWithGCM, decryptWithGCM, cryptoKeyToJSON, govEncryptionDataStr } = lib

import { webcrypto } from 'node:crypto'
const { subtle } = webcrypto

/** ******* Implementation ********/

class MessengerClient {
  constructor(certAuthorityPublicKey, govPublicKey) {
    // the certificate authority DSA public key is used to
    // verify the authenticity and integrity of certificates
    // of other users (see handout and receiveCertificate)

    // you can store data as needed in these objects.
    // Feel free to modify their structure as you see fit.
    this.caPublicKey = certAuthorityPublicKey
    this.govPublicKey = govPublicKey
    this.conns = {} // data for each active connection
    this.certs = {} // certificates of other users
    this.EGKeyPair = {} // keypair from generateCertificate
  }

  /**
   * Generate a certificate to be stored with the certificate authority.
   * The certificate must contain the field "username".
   *
   * Arguments:
   *   username: string
   *
   * Return Type: certificate object/dictionary
   */
  async generateCertificate(username) {
    // Generate ElGamal keypair for this client
    this.EGKeyPair = await generateEG()

    // Create certificate with username and public key
    const certificate = {
      username: username,
      publicKey: this.EGKeyPair.pub
    }

    return certificate
  }

  /**
 * Receive and store another user's certificate.
 *
 * Arguments:
 *   certificate: certificate object/dictionary
 *   signature: ArrayBuffer
 *
 * Return Type: void
 */
  async receiveCertificate(certificate, signature) {
    // The signature will be on the output of stringifying the certificate
    // rather than on the certificate directly.
    const certString = JSON.stringify(certificate)

    // Verify the signature using the certificate authority's public key
    const isValid = await verifyWithECDSA(this.caPublicKey, certString, signature)

    if (!isValid) {
      throw new Error('Invalid certificate signature!')
    }

    // Store the certificate for future communications
    this.certs[certificate.username] = certificate
  }

  /**
 * Generate the message to be sent to another user.
 *
 * Arguments:
 *   name: string
 *   plaintext: string
 *
 * Return Type: Tuple of [dictionary, ArrayBuffer]
 */
  async sendMessage(name, plaintext) {
    // Initialize connection state if this is the first message
    if (!this.conns[name]) {
      // Get the recipient's certificate
      const theirCert = this.certs[name]

      // Compute initial root key from DH of our keypair and their public key
      const dhOutput = await computeDH(this.EGKeyPair.sec, theirCert.publicKey)

      // Initialize the connection state
      this.conns[name] = {
        rootKey: dhOutput,           // Current root key (RK)
        sendingChainKey: null,       // Sending chain key (CKs)
        receivingChainKey: null,     // Receiving chain key (CKr)
        sendingCounter: 0,           // Message number in sending chain (Ns)
        receivingCounter: 0,         // Message number in receiving chain (Nr)
        previousSendingCounter: 0,   // Previous chain length (PN)
        DHSendingKey: null,          // Our current DH ratchet key pair
        DHReceivingKey: theirCert.publicKey,  // Their current DH ratchet public key
        skippedMessageKeys: {}       // Storage for out-of-order messages
      }
    }

    const conn = this.conns[name]

    // Perform DH ratchet if we don't have a sending chain key yet
    // This happens on the first message or after receiving a message
    if (conn.sendingChainKey === null) {
      // Generate new DH ratchet key pair
      conn.DHSendingKey = await generateEG()

      // Compute DH with their public key
      const dhOutput = await computeDH(conn.DHSendingKey.sec, conn.DHReceivingKey)

      // Derive new root key and sending chain key using HKDF
      const [newRootKey, newSendingChainKey] = await HKDF(dhOutput, conn.rootKey, 'ratchet-str')

      conn.rootKey = newRootKey
      conn.sendingChainKey = newSendingChainKey
      conn.previousSendingCounter = conn.sendingCounter
      conn.sendingCounter = 0
    }

    // Derive message key from sending chain key
    const messageKey = await HMACtoAESKey(conn.sendingChainKey, 'message-key')

    // Update sending chain key for next message
    conn.sendingChainKey = await HMACtoHMACKey(conn.sendingChainKey, 'chain-key')

    // Increment sending counter
    const currentCounter = conn.sendingCounter
    conn.sendingCounter++

    // Encrypt the message key for the government
    const govIV = genRandomSalt()
    const dhGov = await computeDH(this.EGKeyPair.sec, this.govPublicKey)
    const govKey = await HMACtoAESKey(dhGov, govEncryptionDataStr)

    // Export the message key as raw ArrayBuffer for government encryption
    const messageKeyBuffer = await subtle.exportKey('raw', messageKey)
    const cGov = await encryptWithGCM(govKey, messageKeyBuffer, govIV)

    // Create header with necessary information for receiver
    const header = {
      vGov: this.EGKeyPair.pub,        // Our public key for government
      cGov: cGov,                       // Encrypted message key for government
      ivGov: govIV,                     // IV for government encryption
      DHRatchetKey: conn.DHSendingKey.pub,  // Our current DH ratchet public key
      previousCounter: conn.previousSendingCounter,  // Previous chain length
      messageCounter: currentCounter,   // Current message number
      receiverIV: null                  // Will be set below
    }

    // Generate IV for receiver's message encryption
    const receiverIV = genRandomSalt()
    header.receiverIV = receiverIV

    // Encrypt the message with the message key, using header as authenticated data
    const ciphertext = await encryptWithGCM(messageKey, plaintext, receiverIV, JSON.stringify(header))

    return [header, ciphertext]
  }

  /**
 * Decrypt a message received from another user.
 *
 * Arguments:
 *   name: string
 *   [header, ciphertext]: Tuple of [dictionary, ArrayBuffer]
 *
 * Return Type: string
 */
  async receiveMessage(name, [header, ciphertext]) {
    // Initialize connection state if this is the first message
    if (!this.conns[name]) {
      // Get the sender's certificate
      const theirCert = this.certs[name]

      // Compute initial root key from DH of their keypair and our public key
      const dhOutput = await computeDH(this.EGKeyPair.sec, theirCert.publicKey)

      // Initialize the connection state
      this.conns[name] = {
        rootKey: dhOutput,           // Current root key (RK)
        sendingChainKey: null,       // Sending chain key (CKs)
        receivingChainKey: null,     // Receiving chain key (CKr)
        sendingCounter: 0,           // Message number in sending chain (Ns)
        receivingCounter: 0,         // Message number in receiving chain (Nr)
        previousSendingCounter: 0,   // Previous chain length (PN)
        DHSendingKey: null,          // Our current DH ratchet key pair
        DHReceivingKey: theirCert.publicKey,  // Their current DH ratchet public key
        skippedMessageKeys: {}       // Storage for out-of-order messages: {DHKey+counter: messageKey}
      }
    }

    const conn = this.conns[name]

    // Check if we need to perform DH ratchet (if their DH key changed)
    const theirDHKey = header.DHRatchetKey

    // Convert keys to JSON for comparison
    const currentKeyJSON = await cryptoKeyToJSON(conn.DHReceivingKey)
    const newKeyJSON = await cryptoKeyToJSON(theirDHKey)

    // Create a unique key identifier for this DH key + message counter
    const dhKeyId = JSON.stringify(newKeyJSON)
    const messageKeyId = dhKeyId + ':' + header.messageCounter

    // Check if we have a stored key for this message (out-of-order delivery)
    if (conn.skippedMessageKeys[messageKeyId]) {
      const messageKey = conn.skippedMessageKeys[messageKeyId]
      delete conn.skippedMessageKeys[messageKeyId]

      // Decrypt the message with the stored key
      const plaintextBuffer = await decryptWithGCM(messageKey, ciphertext, header.receiverIV, JSON.stringify(header))
      return bufferToString(plaintextBuffer)
    }

    if (JSON.stringify(currentKeyJSON) !== JSON.stringify(newKeyJSON)) {
      // Their DH ratchet key has changed, perform DH ratchet

      // Before switching chains, store remaining keys from the old receiving chain
      // This handles messages from the old chain that arrive after the DH ratchet
      if (conn.receivingChainKey) {
        const oldDhKeyId = JSON.stringify(currentKeyJSON)
        const MAX_SKIP = 100  // Maximum number of message keys to store

        // Store keys for potential out-of-order messages from the old chain
        for (let i = conn.receivingCounter; i < conn.receivingCounter + MAX_SKIP; i++) {
          const skippedMessageKey = await HMACtoAESKey(conn.receivingChainKey, 'message-key')
          const skippedKeyId = oldDhKeyId + ':' + i
          conn.skippedMessageKeys[skippedKeyId] = skippedMessageKey

          conn.receivingChainKey = await HMACtoHMACKey(conn.receivingChainKey, 'chain-key')
        }
      }

      // Store the previous receiving chain counter
      conn.previousSendingCounter = conn.sendingCounter

      // Update to their new DH public key
      conn.DHReceivingKey = theirDHKey

      // Compute DH with their new public key
      if (conn.DHSendingKey) {
        const dhOutput = await computeDH(conn.DHSendingKey.sec, conn.DHReceivingKey)

        // Derive new root key and receiving chain key using HKDF
        const [newRootKey, newReceivingChainKey] = await HKDF(dhOutput, conn.rootKey, 'ratchet-str')

        conn.rootKey = newRootKey
        conn.receivingChainKey = newReceivingChainKey
      } else {
        // First message received, just derive receiving chain from their DH key
        const dhOutput = await computeDH(this.EGKeyPair.sec, conn.DHReceivingKey)

        // Derive new root key and receiving chain key using HKDF
        const [newRootKey, newReceivingChainKey] = await HKDF(dhOutput, conn.rootKey, 'ratchet-str')

        conn.rootKey = newRootKey
        conn.receivingChainKey = newReceivingChainKey
      }

      conn.receivingCounter = 0
      conn.sendingChainKey = null  // Reset sending chain to force DH ratchet on next send
    }

    // Handle out-of-order messages by storing skipped keys
    if (header.messageCounter > conn.receivingCounter) {
      // Skip forward and store all intermediate message keys
      const oldDhKeyId = JSON.stringify(currentKeyJSON)

      while (conn.receivingCounter < header.messageCounter) {
        // Derive message key for this skipped message
        const skippedMessageKey = await HMACtoAESKey(conn.receivingChainKey, 'message-key')

        // Store it with the DH key + counter as identifier
        const skippedKeyId = oldDhKeyId + ':' + conn.receivingCounter
        conn.skippedMessageKeys[skippedKeyId] = skippedMessageKey

        // Update chain key
        conn.receivingChainKey = await HMACtoHMACKey(conn.receivingChainKey, 'chain-key')
        conn.receivingCounter++
      }
    } else if (header.messageCounter < conn.receivingCounter) {
      // This should have been handled by the skipped keys lookup above
      throw new Error('Message counter is less than expected but no stored key found!')
    }

    // Now header.messageCounter === conn.receivingCounter
    // Derive message key from receiving chain key
    const messageKey = await HMACtoAESKey(conn.receivingChainKey, 'message-key')

    // Update receiving chain key for next message
    conn.receivingChainKey = await HMACtoHMACKey(conn.receivingChainKey, 'chain-key')

    // Increment receiving counter
    conn.receivingCounter++

    // Decrypt the message with the message key, using header as authenticated data
    const plaintextBuffer = await decryptWithGCM(messageKey, ciphertext, header.receiverIV, JSON.stringify(header))

    const plaintext = bufferToString(plaintextBuffer)
    return plaintext
  }
};

export default {
  MessengerClient
}
