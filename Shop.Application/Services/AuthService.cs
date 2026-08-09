using AutoMapper;
using Shop.Application.DTOs.UserDTOs;
using Shop.Application.Interfaces.Helpers;
using Shop.Application.Interfaces.Repository;
using Shop.Application.Interfaces.Services;
using Shop.Domain.Models;

namespace Shop.Application.Services;

public class AuthService(
    IMapper _mapper,
    IAuthRepository _repository,
    IHashHelper _hashHelper,
    IJWTService _jwtService) : IAuthService
{
    public async Task<(
        UserReadDTO? User,
        string? Token,
        string? RefreshToken)> RegisterAsync(
            UserCreateDTO dto)
    {
        var isExist = await _repository.IsExistEmailAsync(dto.Email);

        if (!isExist)
        {
            var hash = _hashHelper.Hash(dto.Password);
            var user = _mapper.Map<User>(dto);

            var registerUser = await _repository.RegisterUserAsync(
                user,
                hash);

            if (registerUser != null)
            {
                var token = _jwtService.GenerateAccessToken(
                    _mapper.Map<UserLoginDTO>(registerUser),
                    registerUser.Role.ToString());

                var refreshToken =
                    _jwtService.GenerateRefreshToken(
                        registerUser.Id);

                await _repository.AddRefreshTokenAsync(
                    refreshToken);

                return (
                    _mapper.Map<UserReadDTO>(registerUser),
                    token,
                    refreshToken.Token);
            }
        }

        return (null, null, null);
    }

    public async Task<(
        UserReadDTO? User,
        string? Token,
        string? RefreshToken)> LoginAsync(
            UserLoginDTO dto)
    {
        var user = await _repository.GetByEmailAsync(dto.Email);

        if (user == null)
        {
            return (null, null, null);
        }

        var isValidPassword = _hashHelper.IsValidPassword(
            dto.Password,
            user.PasswordHash);

        if (!isValidPassword)
        {
            return (null, null, null);
        }

        var token = _jwtService.GenerateAccessToken(
            dto,
            user.Role.ToString());

        var refreshToken =
            _jwtService.GenerateRefreshToken(user.Id);

        await _repository.AddRefreshTokenAsync(
            refreshToken);

        return (
            _mapper.Map<UserReadDTO>(user),
            token,
            refreshToken.Token);
    }

    public async Task<string?> RefreshAccessTokenAsync(
        string refreshToken)
    {
        var savedRefreshToken =
            await _repository.GetValidRefreshTokenAsync(
                refreshToken);

        if (savedRefreshToken == null)
        {
            return null;
        }

        var userLoginDto = _mapper.Map<UserLoginDTO>(
            savedRefreshToken.User);

        return _jwtService.GenerateAccessToken(
            userLoginDto,
            savedRefreshToken.User.Role.ToString());
    }
}