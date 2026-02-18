package dio.dio_spring_security.config;

import java.util.HashSet;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
//import org.springframework.boot.autoconfigure.security.SecurityProperties.User;
import org.springframework.security.core.GrantedAuthority;
//import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import dio.dio_spring_security.model.User;
import dio.dio_spring_security.repository.UserRepository;

@Service
public class SecurityDatabaseService implements UserDetailsService {
  @Autowired
  private UserRepository userRepository;// injetamos o userrepository

  @Override
  public UserDetails loadUserByUsername(String username) {
    User userEntity = userRepository.findByUsername(username);// implementamos o metodo findByUsername para retornar o
                                                              // usuario existente pelo username da classe user
    if (userEntity == null) {
      throw new UsernameNotFoundException(username);// é verificado se o usuario existe ou nao
    }
    Set<GrantedAuthority> authorities = new HashSet<GrantedAuthority>();// e a partir daqui o springboot se "encarrega"
                                                                        // de validar as caracteristicas de segurança
                                                                        // desse usuario
    userEntity.getRoles().forEach(role -> {
      authorities.add(new SimpleGrantedAuthority("ROLE_" + role));// quando verificado ele gera um authorities/roles em
                                                                  // seu contexto e essa role sera composta pelo que foi
                                                                  // definio no cadastro do usuario. Por isso é preciso
                                                                  // colocar o prefixo "ROLE" mais a role que foi
                                                                  // armazenada (Ex: usuario user ou manager)
    });
    UserDetails user = new org.springframework.security.core.userdetails.User(userEntity.getUsername(),
        userEntity.getPassword(),
        authorities);
    return user;
  }
}
