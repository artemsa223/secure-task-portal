package com.appsec.taskportal.service;

/**
 * Thrown when an uploaded file fails validation. The message is safe to
 * show to the user: it never echoes the user-supplied filename.
 */
public class InvalidUploadException extends RuntimeException {
    public InvalidUploadException(String message) {
        super(message);
    }
}
