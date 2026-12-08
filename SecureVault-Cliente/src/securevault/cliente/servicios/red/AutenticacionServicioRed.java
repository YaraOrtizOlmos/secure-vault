/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente.servicios.red;

import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.servicios.IAutenticacionServicio;

/**
 *
 * @author sebas
 */
public class AutenticacionServicioRed implements IAutenticacionServicio {

    @Override
    public void validarCredenciales(String usuario, char[] contrasena) throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public void enviarCodigoMfa(String usuario, String operacion) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public boolean verificarCodigoMfa(String usuario, char[] codigo, String operacion) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public UsuarioDTO iniciarSesionAutorizada(String usuario) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public void cerrarSesion(String tokenAcceso) throws ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }
    
}
