/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Exception.java to edit this template
 */
package securevault.cliente.excepciones;

/**
 *
 * @author sebas
 */
public class ErrorIntegridadException extends Exception {

    /**
     * Creates a new instance of <code>ErrorIntegridadException</code> without
     * detail message.
     */
    public ErrorIntegridadException() {
    }

    /**
     * Constructs an instance of <code>ErrorIntegridadException</code> with the
     * specified detail message.
     *
     * @param msg the detail message.
     */
    public ErrorIntegridadException(String msg) {
        super(msg);
    }
}
