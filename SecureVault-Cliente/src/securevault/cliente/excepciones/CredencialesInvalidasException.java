package securevault.cliente.excepciones;

/**
 *
 * @author sebas
 */
public class CredencialesInvalidasException extends Exception {

    /**
     * Creates a new instance of <code>CredencialesInvalidasException</code>
     * without detail message.
     */
    public CredencialesInvalidasException() {
    }

    /**
     * Constructs an instance of <code>CredencialesInvalidasException</code>
     * with the specified detail message.
     *
     * @param msg the detail message.
     */
    public CredencialesInvalidasException(String msg) {
        super(msg);
    }
}
